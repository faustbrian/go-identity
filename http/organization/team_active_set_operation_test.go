package organizationhttp_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	organizationhttp "github.com/faustbrian/go-identity/http/organization"
	"github.com/faustbrian/go-identity/session"
	organization "github.com/faustbrian/go-organization"
	ratelimit "github.com/faustbrian/go-rate-limit/v2"
	"github.com/faustbrian/go-rate-limit/v2/memory"
)

const activeTeamSelectionBody = `{"teamID":"AAAAAAAAAAAAAAAAAAAAAQ"}`
const activeTeamSelectionCSRF = "AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"

// Native admission and persistence have independent real-Work coverage. This
// transport seam observes ordinary original-cookie custody and closed output.
type activeTeamSetNative struct {
	calls                int
	request              organization.TeamActiveSetRequest
	client               string
	result               *organization.TeamActiveSetResult
	err                  error
	after                func()
	rejectAuthentication bool
	admissions           int
	completed            int
	skipAdmission        bool
	repeatAdmission      bool
	admitActor           identity.UserID
}

func (n *activeTeamSetNative) TeamActiveSet(ctx context.Context, request organization.TeamActiveSetRequest, client string, admit func(context.Context, identity.UserID) error) (organization.TeamActiveSetResult, error) {
	if _, bounded := ctx.Deadline(); !bounded {
		panic("unbounded native team selection")
	}
	n.calls++
	n.request, n.client = request, client
	if n.rejectAuthentication {
		return organization.TeamActiveSetResult{}, organization.ErrForbidden
	}
	if !n.skipAdmission {
		actor := n.admitActor
		if actor == "" {
			actor = "user-a"
		}
		n.admissions++
		if err := admit(ctx, actor); err != nil {
			return organization.TeamActiveSetResult{}, err
		}
		if n.repeatAdmission {
			n.admissions++
			_ = admit(ctx, actor)
		}
		n.completed++
	}
	if n.after != nil {
		n.after()
	}
	if n.result != nil {
		return *n.result, n.err
	}
	return organization.TeamActiveSetResult{Selection: organization.ActiveTeamSelection{SessionID: request.SessionID, TeamID: request.TeamID}}, n.err
}

type activeTeamSafeBackend struct {
	*safeBackend
	calls int
	deny  bool
}

func (b *activeTeamSafeBackend) AdmitStrict(ctx context.Context, request ratelimit.Request) (ratelimit.Decision, error) {
	b.calls++
	if b.deny {
		return ratelimit.Decision{Allowed: false, Remaining: 0, Limit: request.Policy.Limit(), Reset: request.Now.Add(time.Minute), RetryAfter: time.Second, Reason: ratelimit.ReasonLimited}, ratelimit.ErrRejected
	}
	return b.safeBackend.AdmitStrict(ctx, request)
}

func activeTeamSetCountingRate(t *testing.T, f *fixture, config *organizationhttp.ActiveTeamSetConfig) *activeTeamSafeBackend {
	t.Helper()
	store, err := memory.New(memory.Options{MaxKeys: 64, Shards: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	backend := &activeTeamSafeBackend{safeBackend: &safeBackend{Store: store}}
	rate, err := identityhttp.NewSafeRateLimiter(identityhttp.SafeRateConfig{
		Shared: backend, Namespace: "active-team-native-admission", Now: f.c.Now, MaximumDuration: time.Second,
		EmergencyMaximumKeys: 64, Degraded: func(context.Context, identityhttp.SafeRateEvent) error { return nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rate.Close() })
	config.SafeRate = rate
	return backend
}

func TestActiveTeamSetOperationDoesNotChargeBeforeNativeAuthentication(t *testing.T) {
	f, native, config := activeTeamSetFixture(t)
	backend := activeTeamSetCountingRate(t, f, &config)
	native.rejectAuthentication = true
	w := serve(t, activeTeamSetOperation(t, config).Handler, activeTeamSetRequest(f, activeTeamSelectionBody))
	if w.Code != http.StatusForbidden || native.calls != 1 || backend.calls != 0 {
		t.Fatalf("HTTP %d, native calls %d, rate debits %d; native authentication denial must not consume safe rate", w.Code, native.calls, backend.calls)
	}
}

func TestActiveTeamSetOperationNativeAdmissionChargesOnceAndPreservesDenial(t *testing.T) {
	for _, deny := range []bool{false, true} {
		f, native, config := activeTeamSetFixture(t)
		backend := activeTeamSetCountingRate(t, f, &config)
		backend.deny = deny
		w := serve(t, activeTeamSetOperation(t, config).Handler, activeTeamSetRequest(f, activeTeamSelectionBody))
		if deny {
			if w.Code != http.StatusTooManyRequests || native.calls != 1 || native.admissions != 1 || native.completed != 0 || backend.calls != 1 || w.Header().Get("Retry-After") != "1" {
				t.Fatal("native safe-rate denial lost its exact mapping or reached execution", w.Code, native.admissions, native.completed, backend.calls)
			}
			continue
		}
		// One safe admission debits its shared IP and authenticated actor
		// buckets once each, rather than charging again in the HTTP pipeline.
		if w.Code != http.StatusOK || native.calls != 1 || native.admissions != 1 || native.completed != 1 || backend.calls != 2 {
			t.Fatal("completed mutation did not consume exactly one native-authenticated safe admission", w.Code, native.admissions, native.completed, backend.calls)
		}
	}
}

func TestActiveTeamSetOperationRequiresExactlyOneAdmissionForObservedActor(t *testing.T) {
	for _, tc := range []struct {
		name   string
		adjust func(*activeTeamSetNative)
		debits int
	}{
		{"missing callback", func(n *activeTeamSetNative) { n.skipAdmission = true }, 0},
		{"repeated callback", func(n *activeTeamSetNative) { n.repeatAdmission = true }, 2},
		{"different actor", func(n *activeTeamSetNative) { n.admitActor = "other-user" }, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, native, config := activeTeamSetFixture(t)
			backend := activeTeamSetCountingRate(t, f, &config)
			tc.adjust(native)
			w := serve(t, activeTeamSetOperation(t, config).Handler, activeTeamSetRequest(f, activeTeamSelectionBody))
			if w.Code != http.StatusServiceUnavailable || native.calls != 1 || backend.calls != tc.debits || strings.Contains(w.Body.String(), "teamID") {
				t.Fatal("inexact native admission produced success or repeated rate work", w.Code, backend.calls)
			}
		})
	}
}

func activeTeamSetFixture(t *testing.T) (*fixture, *activeTeamSetNative, organizationhttp.ActiveTeamSetConfig) {
	t.Helper()
	f := newFixture(t)
	native := new(activeTeamSetNative)
	cookie, err := session.NewCookiePolicy(session.CookieConfig{Name: "__Host-organization_session", SameSite: http.SameSiteStrictMode})
	if err != nil {
		t.Fatal(err)
	}
	return f, native, organizationhttp.ActiveTeamSetConfig{
		Network: f.c.Network, Sessions: f.c.Sessions, SafeRate: f.c.SafeRate,
		Cookie: cookie, TrustedOrigins: []identityhttp.Origin{"https://tenant.example"},
		Native: native, Now: f.c.Now, MaximumDuration: time.Second,
	}
}

func activeTeamSetRequest(f *fixture, body string) *http.Request {
	r := request(f, "/v1/organization/team/active-set", body, true)
	r.Header.Del("Authorization")
	r.AddCookie(&http.Cookie{Name: "__Host-organization_session", Value: f.wire})
	r.Header.Set("Origin", "https://tenant.example")
	r.Header.Set("X-CSRF-Token", activeTeamSelectionCSRF)
	return r
}

func activeTeamSetOperation(t *testing.T, config organizationhttp.ActiveTeamSetConfig) identityhttp.OperationDescriptor {
	t.Helper()
	op, err := organizationhttp.NewActiveTeamSetOperation(config)
	if err != nil {
		t.Fatal(err)
	}
	return op
}

func TestActiveTeamSetOperationRequiresExplicitNativeCookieDependencies(t *testing.T) {
	for name, adjust := range map[string]func(*organizationhttp.ActiveTeamSetConfig){
		"native":   func(c *organizationhttp.ActiveTeamSetConfig) { c.Native = nil },
		"sessions": func(c *organizationhttp.ActiveTeamSetConfig) { c.Sessions = nil },
		"rate":     func(c *organizationhttp.ActiveTeamSetConfig) { c.SafeRate = nil },
		"cookie":   func(c *organizationhttp.ActiveTeamSetConfig) { c.Cookie = session.CookiePolicy{} },
		"origins":  func(c *organizationhttp.ActiveTeamSetConfig) { c.TrustedOrigins = nil },
		"clock":    func(c *organizationhttp.ActiveTeamSetConfig) { c.Now = nil },
		"duration": func(c *organizationhttp.ActiveTeamSetConfig) { c.MaximumDuration = 0 },
	} {
		t.Run(name, func(t *testing.T) {
			_, native, config := activeTeamSetFixture(t)
			adjust(&config)
			if _, err := organizationhttp.NewActiveTeamSetOperation(config); err == nil || native.calls != 0 {
				t.Fatal("missing selected dependency was accepted or construction called native")
			}
		})
	}
}

func TestActiveTeamSetOperationPreservesExactOriginalCookieIntent(t *testing.T) {
	for _, body := range []string{activeTeamSelectionBody, `{"teamID":null}`} {
		t.Run(body, func(t *testing.T) {
			f, native, config := activeTeamSetFixture(t)
			op := activeTeamSetOperation(t, config)
			feature, err := identityhttp.NewFeature(identityhttp.FeatureConfig{ID: "organization", Operations: []identityhttp.OperationDescriptor{op}})
			if err != nil {
				t.Fatal(err)
			}
			handler, document, err := identityhttp.NewDocumentedHandler(t.Context(), identityhttp.DocumentConfig{Title: "Selected active team", Version: "1"}, identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
			if err != nil || len(document.Operations()) != 1 || native.calls != 0 {
				t.Fatal("explicit cookie operation could not build its real documented router without native IO", err)
			}
			w := serve(t, handler, activeTeamSetRequest(f, body))
			if w.Code != http.StatusOK || native.calls != 1 || native.request.Validate() != nil {
				t.Fatalf("HTTP %d, native calls %d; original native intent invalid", w.Code, native.calls)
			}
			proof, err := native.request.Authentication.CSRF.Reveal()
			key, _ := identity.NewIdempotencyKey([]byte("original-key"))
			wantKey, _ := key.Digest([32]byte{1})
			gotKey, keyErr := native.request.IdempotencyKey.Digest([32]byte{1})
			if err != nil || keyErr != nil || proof != activeTeamSelectionCSRF || native.request.Authentication.Cookie.Token() != f.wire || native.request.Authentication.TenantID != "tenant-a" || native.request.SessionID != "session-a" || gotKey != wantKey || native.request.CorrelationID == "" || native.client != "198.51.100.7" {
				t.Fatal("transport changed exact tenant, original session, cookie, synchronizer, key or canonical client")
			}
			want := "{\"teamID\":\"AAAAAAAAAAAAAAAAAAAAAQ\"}\n"
			if body == `{"teamID":null}` {
				want = "{\"teamID\":null}\n"
				if native.request.TeamID.Present || native.request.TeamID.Value != "" {
					t.Fatal("explicit clear became a selected or default team")
				}
			}
			if w.Body.String() != want || w.Header().Get("Set-Cookie") != "" || w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("X-Content-Type-Options") != "nosniff" {
				t.Fatal("team selection response exposed more than the exact team-or-null projection")
			}
			csrf := identityhttp.CSRFPolicy{Mode: identityhttp.CSRFSessionState, TokenHeader: "X-CSRF-Token", RefererFallback: identityhttp.RefererFallbackDeny}
			if op.Route.Method != http.MethodPost || op.Route.Path != "/v1/organization/team/active-set" || op.Route.CSRF != csrf || op.Wire == nil {
				t.Fatal("operation did not retain the exact stored original-session CSRF profile")
			}
			var wire struct {
				Security []map[string][]string `json:"security"`
			}
			if json.Unmarshal(op.Wire.Definition, &wire) != nil || len(wire.Security) != 1 || len(wire.Security[0]) != 1 || len(op.Wire.SecuritySchemes) != 1 {
				t.Fatal("wire did not retain one explicitly selected cookie credential")
			}
		})
	}
}

func TestActiveTeamSetOperationRejectsIncompleteOrdinaryRequestsBeforeOwners(t *testing.T) {
	for name, adjust := range map[string]func(*http.Request){
		"missing cookie":  func(r *http.Request) { r.Header.Del("Cookie") },
		"missing origin":  func(r *http.Request) { r.Header.Del("Origin") },
		"missing CSRF":    func(r *http.Request) { r.Header.Del("X-CSRF-Token") },
		"missing key":     func(r *http.Request) { r.Header.Del("Idempotency-Key") },
		"Authorization":   func(r *http.Request) { r.Header.Set("Authorization", "Bearer unused") },
		"query selector":  func(r *http.Request) { r.URL.RawQuery = "teamID=other" },
		"plaintext":       func(r *http.Request) { r.TLS = nil },
		"wrong method":    func(r *http.Request) { r.Method = http.MethodGet },
		"different route": func(r *http.Request) { r.URL.Path = "/v1/organization/active-set" },
	} {
		t.Run(name, func(t *testing.T) {
			f, native, config := activeTeamSetFixture(t)
			r := activeTeamSetRequest(f, activeTeamSelectionBody)
			adjust(r)
			before := f.reads.Load()
			w := serve(t, activeTeamSetOperation(t, config).Handler, r)
			if w.Code < 400 || native.calls != 0 || f.reads.Load() != before {
				t.Fatal("incomplete ordinary request reached an owner", w.Code)
			}
		})
	}
	for _, body := range []string{`{}`, `{"teamID":""}`, `{"teamID":false}`, `{"teamID":null,"organizationID":"other"}`} {
		f, native, config := activeTeamSetFixture(t)
		w := serve(t, activeTeamSetOperation(t, config).Handler, activeTeamSetRequest(f, body))
		if w.Code != 400 || native.calls != 0 {
			t.Fatal("invalid selection or caller organization reached native mutation", w.Code)
		}
	}
}

func TestActiveTeamSetOperationPreservesNativeFailureAndExactResultScope(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
		code int
	}{
		{"denied", organization.ErrForbidden, 403},
		{"conflict", organization.ErrConflict, 409},
		{"unavailable", organization.ErrUnavailable, 503},
		{"unknown", identity.UnknownCommitError{}, 503},
		{"private error", errors.New("private native detail"), 503},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, native, config := activeTeamSetFixture(t)
			native.err = tc.err
			w := serve(t, activeTeamSetOperation(t, config).Handler, activeTeamSetRequest(f, activeTeamSelectionBody))
			if w.Code != tc.code || native.calls != 1 || strings.Contains(w.Body.String(), "teamID") || strings.Contains(w.Body.String(), "private native detail") {
				t.Fatal("native failure became success or exposed a selection", w.Code)
			}
		})
	}
	for _, selection := range []organization.ActiveTeamSelection{
		{SessionID: "another-session", TeamID: organization.OptionalTeamID{Present: true, Value: "AAAAAAAAAAAAAAAAAAAAAQ"}},
		{SessionID: "session-a", TeamID: organization.OptionalTeamID{Present: true, Value: "invalid"}},
		{SessionID: "session-a", TeamID: organization.OptionalTeamID{Value: "hidden"}},
	} {
		f, native, config := activeTeamSetFixture(t)
		native.result = &organization.TeamActiveSetResult{Selection: selection}
		w := serve(t, activeTeamSetOperation(t, config).Handler, activeTeamSetRequest(f, activeTeamSelectionBody))
		if w.Code != 503 || strings.Contains(w.Body.String(), "teamID") {
			t.Fatal("inexact native session/selection became a successful response")
		}
	}
	f, native, config := activeTeamSetFixture(t)
	f.inactive = true
	if w := serve(t, activeTeamSetOperation(t, config).Handler, activeTeamSetRequest(f, activeTeamSelectionBody)); w.Code != 403 || native.calls != 0 {
		t.Fatal("inactive original session reached native mutation")
	}
}

func TestActiveTeamSetOperationRejectsUnavailableRateAndLateMutationProjection(t *testing.T) {
	f, native, config := activeTeamSetFixture(t)
	op := activeTeamSetOperation(t, config)
	config.SafeRate.Close()
	if w := serve(t, op.Handler, activeTeamSetRequest(f, activeTeamSelectionBody)); w.Code != 503 || native.calls != 1 || native.completed != 0 {
		t.Fatal("unavailable native safe admission reached protected execution")
	}
	f, native, config = activeTeamSetFixture(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	native.after = cancel
	w := httptest.NewRecorder()
	activeTeamSetOperation(t, config).Handler.ServeHTTP(w, activeTeamSetRequest(f, activeTeamSelectionBody).WithContext(ctx))
	if w.Code != 503 || native.calls != 1 || strings.Contains(w.Body.String(), "teamID") {
		t.Fatal("late cancellation invented a successful current selection")
	}
}
