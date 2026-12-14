package scimhttp_test

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	scimhttp "github.com/faustbrian/go-identity/http/scim"
	"github.com/faustbrian/go-identity/session"
	organization "github.com/faustbrian/go-organization"
	scim "github.com/faustbrian/go-scim"
	scimpostgres "github.com/faustbrian/go-scim/postgres"
)

var _ scimhttp.ManagedConnectionCookieTokenRevoker = (*scimpostgres.ManagedConnectionCookieTokenRevoker)(nil)

const managedTokenRevokeCookieValue = "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCA"
const managedTokenRevokeCookieCSRF = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"

// Only the native service is doubled. This observes original transport custody;
// the published PostgreSQL owner's tests establish withdrawal and durable replay.
type managedTokenRevokeCookieOwner struct {
	rate    func(context.Context, organization.Authentication, session.CSRFToken) (identity.UserID, error)
	prepare func(context.Context, scimpostgres.ConnectionTokenRevokePreparationRequest, session.CSRFToken) (identity.Command, error)
	revoke  func(context.Context, scimpostgres.ConnectionTokenRevokeRequest, session.CSRFToken) (scimpostgres.ConnectionTokenRevokeResult, error)
}

func (o *managedTokenRevokeCookieOwner) ConnectionTokenRevokeCookieRateActor(ctx context.Context, auth organization.Authentication, token session.CSRFToken) (identity.UserID, error) {
	return o.rate(ctx, auth, token)
}

func (o *managedTokenRevokeCookieOwner) PrepareConnectionTokenRevokeCookie(ctx context.Context, request scimpostgres.ConnectionTokenRevokePreparationRequest, token session.CSRFToken) (identity.Command, error) {
	return o.prepare(ctx, request, token)
}

func (o *managedTokenRevokeCookieOwner) ConnectionTokenRevokeCookie(ctx context.Context, request scimpostgres.ConnectionTokenRevokeRequest, token session.CSRFToken) (scimpostgres.ConnectionTokenRevokeResult, error) {
	return o.revoke(ctx, request, token)
}

type managedTokenRevokeCookieFixture struct {
	base      *managedCreateFixture
	native    *managedTokenRevokeOwner
	owner     *managedTokenRevokeCookieOwner
	config    scimhttp.ManagedTokenRevokeCookieConfig
	contexts  []context.Context
	rateCalls int
	rateError error
}

func newManagedTokenRevokeCookieFixture(t *testing.T) *managedTokenRevokeCookieFixture {
	t.Helper()
	source := newManagedTokenRevokeFixture(t)
	f := &managedTokenRevokeCookieFixture{base: source.base, native: source.owner, owner: &managedTokenRevokeCookieOwner{}}
	cookie, err := session.NewCookiePolicy(session.CookieConfig{Name: "__Host-revoke_session", SameSite: http.SameSiteStrictMode})
	if err != nil {
		t.Fatal(err)
	}
	token, err := session.ParseCSRFToken(managedTokenRevokeCookieCSRF)
	if err != nil {
		t.Fatal(err)
	}
	key, err := session.NewCSRFKey(1, []byte(strings.Repeat("t", 32)))
	if err != nil {
		t.Fatal(err)
	}
	binding := session.CSRFBinding{TenantID: managedTenant, SessionID: "revoke-session", SessionVersion: 1}
	state, err := token.Digest(key, binding)
	if err != nil {
		t.Fatal(err)
	}
	checkCustody := func(ctx context.Context, auth organization.Authentication, original session.CSRFToken) error {
		t.Helper()
		deadline, ok := ctx.Deadline()
		if !ok || ctx.Err() != nil || time.Until(deadline) > time.Second {
			t.Fatal("native revocation lost its bounded live request lifetime")
		}
		if auth.TenantID != managedTenant || auth.Bearer.Token() != managedTokenRevokeCookieValue {
			t.Fatal("native revocation lost the original tenant or named cookie")
		}
		if state.Check(binding, original, key) != nil {
			return identity.ForbiddenError{}
		}
		return nil
	}
	f.owner.rate = func(ctx context.Context, auth organization.Authentication, original session.CSRFToken) (identity.UserID, error) {
		f.rateCalls++
		f.contexts = append(f.contexts, ctx)
		if err := checkCustody(ctx, auth, original); err != nil {
			return "", err
		}
		return managedActor, f.rateError
	}
	f.owner.prepare = func(ctx context.Context, request scimpostgres.ConnectionTokenRevokePreparationRequest, original session.CSRFToken) (identity.Command, error) {
		if f.rateCalls != len(f.native.preparations)+1 || len(f.base.backend.requests) != f.rateCalls || ctx != f.contexts[len(f.contexts)-1] {
			t.Fatal("original preparation preceded current cookie attribution and shared admin admission")
		}
		if err := checkCustody(ctx, request.Authentication, original); err != nil {
			t.Fatal("original preparation lost its synchronizer")
		}
		return f.native.PrepareConnectionTokenRevoke(ctx, request)
	}
	f.owner.revoke = func(ctx context.Context, request scimpostgres.ConnectionTokenRevokeRequest, original session.CSRFToken) (scimpostgres.ConnectionTokenRevokeResult, error) {
		if len(f.native.preparations) != len(f.native.requests)+1 || len(f.base.backend.requests) != len(f.native.preparations) || ctx != f.contexts[len(f.contexts)-1] {
			t.Fatal("native revocation escaped original preparation or admitted request lifetime")
		}
		if err := checkCustody(ctx, request.Authentication, original); err != nil {
			t.Fatal("native revocation lost its synchronizer")
		}
		return f.native.ConnectionTokenRevoke(ctx, request)
	}
	f.config = scimhttp.ManagedTokenRevokeCookieConfig{
		Network: f.base.config.Network, Cookie: cookie, TrustedOrigins: []identityhttp.Origin{"https://tenant.example"},
		Revoker: f.owner, AdminRate: f.base.config.AdminRate, MaximumDuration: time.Second,
	}
	return f
}

func (f *managedTokenRevokeCookieFixture) handler(t *testing.T) http.Handler {
	t.Helper()
	feature, err := scimhttp.NewManagedTokenRevokeCookieFeature(f.config)
	if err != nil {
		t.Fatal(err)
	}
	handler, err := identityhttp.NewSelectedHandler(identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
	if err != nil {
		t.Fatal(err)
	}
	return handler
}

func (f *managedTokenRevokeCookieFixture) request(body string) *http.Request {
	r := f.base.request(body)
	r.URL.Path, r.RequestURI = managedTokenRevokePath, managedTokenRevokePath
	r.Header.Del("Authorization")
	r.Header.Del("Idempotency-Key")
	r.Header.Set("Origin", "https://tenant.example")
	r.Header.Set("X-CSRF-Token", managedTokenRevokeCookieCSRF)
	r.AddCookie(&http.Cookie{Name: "__Host-revoke_session", Value: managedTokenRevokeCookieValue})
	return r
}

func TestManagedTokenRevokeCookiePreservesOriginalCustodyAndRepeatResponse(t *testing.T) {
	f := newManagedTokenRevokeCookieFixture(t)
	handler := f.handler(t)
	for range 2 {
		w := managedServe(handler, f.request(managedTokenRevokeBody))
		if w.Code != http.StatusOK || w.Body.String() != `{"propagation":"revoked"}` {
			t.Fatalf("original cookie revocation was not confirmed: status %d", w.Code)
		}
		if w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("X-Content-Type-Options") != "nosniff" || w.Header().Get("Set-Cookie") != "" {
			t.Fatal("revocation response changed the session or lost safe headers")
		}
	}
	if len(f.native.preparations) != 2 || len(f.native.requests) != 2 || len(f.base.backend.requests) != 2 {
		t.Fatal("each explicit repeat did not use one native original and fresh shared admission")
	}
	for i, prepared := range f.native.preparations {
		executed := f.native.requests[i]
		if prepared.Authentication.TenantID != managedTenant || prepared.Authentication.Bearer.Token() != managedTokenRevokeCookieValue || prepared.ConnectionID != managedConnection || prepared.TokenID != managedTokenRevokeToken || prepared.ExpectedVersion != 7 {
			t.Fatal("preparation changed the original cookie or exact target")
		}
		if executed.Authentication.TenantID != prepared.Authentication.TenantID || executed.Authentication.Bearer.Token() != prepared.Authentication.Bearer.Token() || executed.ConnectionID != prepared.ConnectionID || executed.TokenID != prepared.TokenID || executed.ExpectedVersion != prepared.ExpectedVersion || executed.Command != f.native.command || executed.Command == (identity.Command{}) {
			t.Fatal("execution replaced original prepared custody")
		}
	}
}

func TestManagedTokenRevokeCookieRequiresBrowserAdmission(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*http.Request)
		status int
	}{
		{"missing cookie", func(r *http.Request) { r.Header.Del("Cookie") }, 401},
		{"missing origin", func(r *http.Request) { r.Header.Del("Origin") }, 403},
		{"missing synchronizer", func(r *http.Request) { r.Header.Del("X-CSRF-Token") }, 403},
		{"bearer selection", func(r *http.Request) { r.Header.Set("Authorization", "Bearer explicit-other-profile") }, 400},
		{"caller retry key", func(r *http.Request) { r.Header.Set("Idempotency-Key", "unsupported-client-key") }, 400},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newManagedTokenRevokeCookieFixture(t)
			r := f.request(managedTokenRevokeBody)
			tc.change(r)
			w := managedServe(f.handler(t), r)
			if w.Code != tc.status || len(f.base.backend.requests) != 0 || len(f.native.preparations) != 0 || len(f.native.requests) != 0 || w.Header().Get("WWW-Authenticate") != "" {
				t.Fatalf("browser admission denial reached protected effects: status %d want %d", w.Code, tc.status)
			}
		})
	}
}

func TestManagedTokenRevokeCookieRejectsIncompleteSelection(t *testing.T) {
	for _, body := range []string{
		`{}`, strings.Replace(managedTokenRevokeBody, `"tokenID":`, `"TokenID":`, 1),
		strings.Replace(managedTokenRevokeBody, `"expectedVersion":7`, `"expectedVersion":0`, 1),
		strings.Replace(managedTokenRevokeBody, `"tokenID":`, `"commandID":"caller-owned","tokenID":`, 1),
	} {
		f := newManagedTokenRevokeCookieFixture(t)
		w := managedServe(f.handler(t), f.request(body))
		if w.Code != http.StatusBadRequest || f.rateCalls != 0 || len(f.base.backend.requests) != 0 || len(f.native.preparations) != 0 {
			t.Fatalf("invalid target acquired admission or native custody: status %d", w.Code)
		}
	}
}

func TestManagedTokenRevokeCookieWithholdsUnconfirmedResults(t *testing.T) {
	for _, mode := range []string{"actor-denied", "rate-denied", "rate-unavailable", "prepare-unknown", "empty-command", "native-unknown", "native-error", "unselected-result", "cancel-after-prepare", "cancel-after-revoke"} {
		t.Run(mode, func(t *testing.T) {
			f := newManagedTokenRevokeCookieFixture(t)
			r := f.request(managedTokenRevokeBody)
			wantStatus, wantPrepare, wantExecute := 503, 1, 1
			switch mode {
			case "actor-denied":
				f.rateError = identity.ForbiddenError{}
				wantStatus, wantPrepare, wantExecute = 403, 0, 0
			case "rate-denied", "rate-unavailable":
				f.base.backend.mode = "limited"
				wantStatus, wantPrepare, wantExecute = 429, 0, 0
				if mode == "rate-unavailable" {
					f.base.backend.mode, wantStatus = "unavailable", 503
				}
			case "prepare-unknown":
				f.native.preparationErr, wantExecute = identity.UnknownCommitError{}, 0
			case "empty-command":
				f.native.command, wantExecute = identity.Command{}, 0
			case "native-unknown":
				f.native.err = identity.UnknownCommitError{}
			case "native-error":
				f.native.err = errors.New("private native diagnostic")
			case "unselected-result":
				f.native.result.Propagation = scim.PropagationPending
			case "cancel-after-prepare", "cancel-after-revoke":
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				r = r.WithContext(ctx)
				if mode == "cancel-after-prepare" {
					f.native.afterPrepare, wantExecute = cancel, 0
				} else {
					f.native.afterRevoke = cancel
				}
			}
			w := managedServe(f.handler(t), r)
			if w.Code != wantStatus || len(f.native.preparations) != wantPrepare || len(f.native.requests) != wantExecute || strings.Contains(w.Body.String(), `"propagation"`) || strings.Contains(w.Body.String(), "private") || strings.Contains(w.Body.String(), managedTokenRevokeCookieValue) {
				t.Fatalf("unconfirmed native result became HTTP success or crossed a later phase: status %d want %d", w.Code, wantStatus)
			}
			if mode == "rate-denied" && w.Header().Get("Retry-After") != "2" {
				t.Fatal("shared admin denial lost its rounded retry delay")
			}
		})
	}
}
