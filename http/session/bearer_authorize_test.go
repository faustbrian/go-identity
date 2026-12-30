package sessionhttp_test

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	"github.com/faustbrian/go-identity/session"
)

const bearerAuthorizeBody = `{"sessionID":"session-source","sessionVersion":7,"audience":"native-app","origin":"https://app.example","lifetimeSeconds":300,"transport":"body"}`

var _ sessionhttp.BearerAuthorizeRateLimiter = (*identityhttp.KeyedSecretRateLimiter)(nil)

type bearerAuthorizeRate struct {
	calls  int
	result identityhttp.AuthRateResult
	err    error
}

func (*bearerAuthorizeRate) Configured() bool { return true }
func (r *bearerAuthorizeRate) AdmitSessionBearerAuthorizeIP(ctx context.Context, facts identityhttp.NetworkFacts) (identityhttp.AuthRateResult, error) {
	r.calls++
	if _, bounded := ctx.Deadline(); !bounded || facts.TenantID() != "tenant-a" {
		return identityhttp.AuthRateResult{}, identityhttp.ErrUnavailable
	}
	return r.result, r.err
}

func bearerAuthorizeConfig(t *testing.T) (sessionhttp.BearerAuthorizeConfig, *bearerAuthorizeRate) {
	t.Helper()
	issue, _ := bearerIssueConfig(t, session.BearerTransportBody)
	cookie, _ := session.NewCookiePolicy(session.CookieConfig{Name: "__Host-identity_session", SameSite: http.SameSiteLaxMode})
	target, _ := session.NewBearerIssuanceTarget("https://app.example", "native-app", session.BearerTransportBody)
	rate := &bearerAuthorizeRate{result: identityhttp.AuthRateResult{Allowed: true}}
	return sessionhttp.BearerAuthorizeConfig{Network: issue.Network, Origin: issue.Origin, Cookie: cookie, Target: target, Rate: rate, Now: issue.Now, MaximumDuration: time.Second,
		Authorize: func(context.Context, sessionhttp.BearerAuthorizeInput) (sessionhttp.BearerAuthorization, error) {
			return sessionhttp.BearerAuthorization{}, identity.ForbiddenError{}
		}}, rate
}

func bearerAuthorizeRequest(body string) *http.Request {
	r := httptest.NewRequest(http.MethodPost, "/v1/session/bearer-authorize", strings.NewReader(body))
	r.Host, r.RemoteAddr, r.TLS = "tenant.example", "198.51.100.8:1234", &tls.ConnectionState{}
	r.Header.Set("Origin", "https://app.example")
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Cookie", "__Host-identity_session="+strings.Repeat("A", 43))
	r.Header.Set("X-CSRF-Token", strings.Repeat("A", 43))
	r.Header.Set("Idempotency-Key", "original-browser-retry-key")
	return r
}

func bearerAuthorizeHandler(t *testing.T, c sessionhttp.BearerAuthorizeConfig) http.Handler {
	t.Helper()
	op, err := sessionhttp.NewBearerAuthorizeOperation(c)
	if err != nil {
		t.Fatal(err)
	}
	return op.Handler
}

func bearerAuthorizeRouter(t *testing.T, c sessionhttp.BearerAuthorizeConfig, middleware ...identityhttp.MiddlewareDescriptor) http.Handler {
	t.Helper()
	op, err := sessionhttp.NewBearerAuthorizeOperation(c)
	if err != nil {
		t.Fatal(err)
	}
	feature, err := identityhttp.NewFeature(identityhttp.FeatureConfig{ID: "identity/session", Operations: []identityhttp.OperationDescriptor{op}})
	if err != nil {
		t.Fatal(err)
	}
	ops, err := identityhttp.NewOperationDescriptors(identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
	if err != nil {
		t.Fatal(err)
	}
	cors := identityhttp.CORSRoutePolicy{Method: http.MethodPost, Path: "/v1/session/bearer-authorize", Credentials: identityhttp.CORSCookieCredentials, Origins: []identityhttp.Origin{c.Origin}, AllowedHeaders: []string{"Content-Type", "X-CSRF-Token", "Idempotency-Key"}}
	h, doc, err := identityhttp.NewRouter(identityhttp.TransportPolicy{Network: c.Network, CORS: []identityhttp.CORSRoutePolicy{cors}, HandlerTimeout: time.Second, Document: identityhttp.DocumentConfig{Title: "Selected browser bearer authorization", Version: "1"}}, ops, middleware)
	if err != nil || len(doc.Operations()) != 1 {
		t.Fatal("router/OpenAPI composition failed", err)
	}
	if strings.Contains(string(doc.JSON()), string(c.Origin)) || strings.Contains(string(doc.JSON()), c.Target.Audience()) {
		t.Fatal("wire schema disclosed runtime trust configuration")
	}
	return h
}

func bearerAuthorizedResult(t *testing.T, c sessionhttp.BearerAuthorizeConfig) sessionhttp.BearerAuthorization {
	t.Helper()
	id, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	proof, _ := session.ParseBearerContinuation(strings.Repeat("c", 32))
	op := identity.FeatureOperation{Owner: "identity/session", OperationID: "identity.session.bearer-authorize", SchemaID: "session-bearer-authorize", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired, VersionPolicy: identity.FeatureVersionSequentialOrUnchanged}
	out := sessionhttp.BearerAuthorization{Receipt: identity.CommandResult{Binding: identity.CommandBinding{CommandID: id, TenantID: "tenant-a", UserID: "user-a", ActorID: "user-a", ActorKind: authorization.SubjectUser, OperationID: op.OperationID, PolicyID: "policy", PolicyVersion: 1, SchemaID: op.SchemaID, SchemaVersion: op.SchemaVersion, CorrelationID: "authorization-request", RecordID: "session-source"}, Outcome: identity.CommitOutcomeCommitted, AuditEventID: "audit-event", Feature: &identity.FeatureReceipt{Operation: op, BeforeVersion: 7, AfterVersion: 7}}, Authorization: session.BearerAuthorizeResult{Continuation: proof, ExpiresAt: c.Now().Add(time.Minute)}}
	if err := out.Receipt.Validate(); err != nil {
		t.Fatal("synthetic committed receipt is invalid", err)
	}
	return out
}

func TestBearerAuthorizeHTTPDeliversContinuationOnceWithoutRenewingBrowserState(t *testing.T) {
	c, rate := bearerAuthorizeConfig(t)
	out := bearerAuthorizedResult(t, c)
	c.Authorize = func(ctx context.Context, in sessionhttp.BearerAuthorizeInput) (sessionhttp.BearerAuthorization, error) {
		if _, bounded := ctx.Deadline(); !bounded || in.Source.TenantID != "tenant-a" || in.Source.Credential.Kind() != session.CredentialCookie || in.Origin != "https://app.example" || in.Network.String() != "198.51.100.8" || in.Intent.Validate(c.Target) != nil || in.Intent.SessionID != "session-source" || in.Intent.SessionVersion != 7 || in.Intent.Lifetime != 5*time.Minute {
			t.Error("original browser custody or bounded intent changed")
		}
		return out, nil
	}
	h := bearerAuthorizeHandler(t, c)
	for attempt := 0; attempt < 2; attempt++ {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, bearerAuthorizeRequest(bearerAuthorizeBody))
		assertBearerIssueProtected(t, w)
		if attempt == 1 {
			if w.Code != 503 || strings.Contains(w.Body.String(), strings.Repeat("c", 32)) {
				t.Fatal("custody redelivered")
			}
			continue
		}
		var body map[string]any
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &body) != nil || len(body) != 3 || body["continuation"] != strings.Repeat("c", 32) || body["expires_at"] != out.Authorization.ExpiresAt.Format(time.RFC3339Nano) || body["issue_path"] != "/v1/session/bearer-issue" {
			t.Fatalf("canonical continuation response missing: status %d", w.Code)
		}
		if w.Header().Get("X-Session-Version") != "" || w.Header().Get("X-Identity-Session-Bearer") != "" {
			t.Fatal("authorization renewed browser state or emitted a bearer")
		}
	}
	if rate.calls != 2 {
		t.Fatal("request did not use shared IP admission")
	}
}

func TestBearerAuthorizeHTTPRejectsChangedEnvelopeBeforeOwner(t *testing.T) {
	for name, mutate := range map[string]func(*http.Request){
		"absent source":       func(r *http.Request) { r.Header.Del("Cookie") },
		"absent csrf":         func(r *http.Request) { r.Header.Del("X-CSRF-Token") },
		"absent key":          func(r *http.Request) { r.Header.Del("Idempotency-Key") },
		"short key":           func(r *http.Request) { r.Header.Set("Idempotency-Key", "short") },
		"transport override":  func(r *http.Request) { r.Header.Set("X-Session-Transport", "body") },
		"duplicate key":       func(r *http.Request) { r.Header.Add("Idempotency-Key", "original-browser-retry-key") },
		"authorization input": func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+strings.Repeat("A", 43)) },
		"different origin":    func(r *http.Request) { r.Header.Set("Origin", "https://other.example") },
		"query":               func(r *http.Request) { r.URL.RawQuery = "mode=other" },
		"other route":         func(r *http.Request) { r.URL.Path += "-preview" },
		"method":              func(r *http.Request) { r.Method = http.MethodGet },
	} {
		t.Run(name, func(t *testing.T) {
			c, rate := bearerAuthorizeConfig(t)
			calls := 0
			c.Authorize = func(context.Context, sessionhttp.BearerAuthorizeInput) (sessionhttp.BearerAuthorization, error) {
				calls++
				return sessionhttp.BearerAuthorization{}, nil
			}
			r := bearerAuthorizeRequest(bearerAuthorizeBody)
			mutate(r)
			w := httptest.NewRecorder()
			bearerAuthorizeHandler(t, c).ServeHTTP(w, r)
			assertBearerIssueProtected(t, w)
			if w.Code < 400 || calls != 0 || rate.calls != 0 {
				t.Fatal("invalid envelope reached owner or shared admission")
			}
		})
	}
	for name, body := range map[string]string{
		"unknown field":        strings.TrimSuffix(bearerAuthorizeBody, "}") + `,"extra":true}`,
		"changed audience":     strings.Replace(bearerAuthorizeBody, "native-app", "other", 1),
		"changed bound origin": strings.Replace(bearerAuthorizeBody, "app.example", "other.example", 1),
		"changed transport":    strings.Replace(bearerAuthorizeBody, `"body"`, `"response-header"`, 1),
		"zero lifetime":        strings.Replace(bearerAuthorizeBody, ":300", ":0", 1),
		"long lifetime":        strings.Replace(bearerAuthorizeBody, ":300", ":901", 1),
		"case alias":           strings.Replace(bearerAuthorizeBody, "sessionID", "SessionID", 1),
	} {
		t.Run(name, func(t *testing.T) {
			c, rate := bearerAuthorizeConfig(t)
			w := httptest.NewRecorder()
			bearerAuthorizeHandler(t, c).ServeHTTP(w, bearerAuthorizeRequest(body))
			if w.Code != 400 || rate.calls != 0 {
				t.Fatal("changed intent admitted", w.Code)
			}
		})
	}
}

func TestBearerAuthorizeHTTPWithholdsUncommittedReplayedOrMismatchedResults(t *testing.T) {
	for name, mutate := range map[string]func(*sessionhttp.BearerAuthorization) error{
		"denied": func(*sessionhttp.BearerAuthorization) error { return identity.ForbiddenError{} },
		"unknown error": func(*sessionhttp.BearerAuthorization) error {
			return identity.UnknownCommitError{CommandID: adminStatusCommand}
		},
		"private diagnostic": func(*sessionhttp.BearerAuthorization) error { return errors.New("private diagnostic") },
		"panic":              func(*sessionhttp.BearerAuthorization) error { panic("private diagnostic") },
		"replay":             func(r *sessionhttp.BearerAuthorization) error { r.Replayed = true; return nil },
		"unknown receipt": func(r *sessionhttp.BearerAuthorization) error {
			r.Receipt.Outcome = identity.CommitOutcomeUnknown
			return nil
		},
		"different tenant":  func(r *sessionhttp.BearerAuthorization) error { r.Receipt.Binding.TenantID = "other"; return nil },
		"different session": func(r *sessionhttp.BearerAuthorization) error { r.Receipt.Binding.RecordID = "other"; return nil },
		"different version": func(r *sessionhttp.BearerAuthorization) error { r.Receipt.Feature.AfterVersion = 8; return nil },
		"different operation": func(r *sessionhttp.BearerAuthorization) error {
			r.Receipt.Binding.OperationID = "identity.session.bearer-issue"
			return nil
		},
		"missing receipt": func(r *sessionhttp.BearerAuthorization) error { r.Receipt = identity.CommandResult{}; return nil },
		"expired": func(r *sessionhttp.BearerAuthorization) error {
			r.Authorization.ExpiresAt = r.Authorization.ExpiresAt.Add(-time.Minute)
			return nil
		},
		"overlong expiry": func(r *sessionhttp.BearerAuthorization) error {
			r.Authorization.ExpiresAt = r.Authorization.ExpiresAt.Add(time.Second)
			return nil
		},
	} {
		t.Run(name, func(t *testing.T) {
			c, _ := bearerAuthorizeConfig(t)
			out := bearerAuthorizedResult(t, c)
			custody := out.Authorization.Continuation
			c.Authorize = func(context.Context, sessionhttp.BearerAuthorizeInput) (sessionhttp.BearerAuthorization, error) {
				err := mutate(&out)
				return out, err
			}
			w := httptest.NewRecorder()
			bearerAuthorizeHandler(t, c).ServeHTTP(w, bearerAuthorizeRequest(bearerAuthorizeBody))
			assertBearerIssueProtected(t, w)
			if w.Code < 400 || strings.Contains(w.Body.String(), strings.Repeat("c", 32)) || strings.Contains(w.Body.String(), "private diagnostic") || strings.Contains(w.Body.String(), adminStatusCommand) {
				t.Fatal("failed result disclosed custody")
			}
			if _, err := custody.Reveal(); err != nil {
				t.Fatal("failed result consumed custody")
			}
		})
	}
}

func TestBearerAuthorizeHTTPRateDenialWithholdsOwner(t *testing.T) {
	c, rate := bearerAuthorizeConfig(t)
	rate.err = identityhttp.ErrRateLimited
	rate.result = identityhttp.AuthRateResult{RetryAfter: time.Minute}
	calls := 0
	c.Authorize = func(context.Context, sessionhttp.BearerAuthorizeInput) (sessionhttp.BearerAuthorization, error) {
		calls++
		return sessionhttp.BearerAuthorization{}, nil
	}
	w := httptest.NewRecorder()
	bearerAuthorizeHandler(t, c).ServeHTTP(w, bearerAuthorizeRequest(bearerAuthorizeBody))
	if w.Code != 429 || w.Header().Get("Retry-After") != "60" || calls != 0 {
		t.Fatal("rate denial did not stop authorization")
	}
}

func TestBearerAuthorizeHTTPKeepsOriginalDeadlineAndCancellation(t *testing.T) {
	for _, canceled := range []bool{false, true} {
		c, _ := bearerAuthorizeConfig(t)
		out := bearerAuthorizedResult(t, c)
		custody := out.Authorization.Continuation
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		now := c.Now()
		c.Now = func() time.Time { return now }
		c.Authorize = func(context.Context, sessionhttp.BearerAuthorizeInput) (sessionhttp.BearerAuthorization, error) {
			if canceled {
				cancel()
			} else {
				now = out.Authorization.ExpiresAt
			}
			return out, nil
		}
		r := bearerAuthorizeRequest(bearerAuthorizeBody).WithContext(ctx)
		w := httptest.NewRecorder()
		bearerAuthorizeHandler(t, c).ServeHTTP(w, r)
		assertBearerIssueProtected(t, w)
		if w.Code != 503 || strings.Contains(w.Body.String(), strings.Repeat("c", 32)) {
			t.Fatal("late or canceled authorization disclosed custody")
		}
		if _, err := custody.Reveal(); err != nil {
			t.Fatal("late or canceled result consumed custody")
		}
	}
}

func TestBearerAuthorizeHTTPRequiresExplicitValidComposition(t *testing.T) {
	for _, mutate := range []func(*sessionhttp.BearerAuthorizeConfig){
		func(c *sessionhttp.BearerAuthorizeConfig) { c.Authorize = nil },
		func(c *sessionhttp.BearerAuthorizeConfig) { c.Rate = nil },
		func(c *sessionhttp.BearerAuthorizeConfig) { c.Rate = (*bearerAuthorizeRate)(nil) },
		func(c *sessionhttp.BearerAuthorizeConfig) { c.Cookie = session.CookiePolicy{} },
		func(c *sessionhttp.BearerAuthorizeConfig) { c.Target = session.BearerIssuanceTarget{} },
		func(c *sessionhttp.BearerAuthorizeConfig) { c.Origin = "https://app.example/" },
		func(c *sessionhttp.BearerAuthorizeConfig) { c.Now = nil },
	} {
		c, _ := bearerAuthorizeConfig(t)
		mutate(&c)
		if _, err := sessionhttp.NewBearerAuthorizeOperation(c); !errors.Is(err, identityhttp.ErrInvalidInput) {
			t.Fatal("invalid composition accepted")
		}
	}
}

func TestBearerAuthorizeHTTPRouterPreflightDoesNotAuthorize(t *testing.T) {
	c, rate := bearerAuthorizeConfig(t)
	calls := 0
	c.Authorize = func(context.Context, sessionhttp.BearerAuthorizeInput) (sessionhttp.BearerAuthorization, error) {
		calls++
		return sessionhttp.BearerAuthorization{}, identity.ForbiddenError{}
	}
	h := bearerAuthorizeRouter(t, c)
	r := bearerAuthorizeRequest("")
	r.Method = http.MethodOptions
	r.Header.Set("Access-Control-Request-Method", http.MethodPost)
	r.Header.Set("Access-Control-Request-Headers", "content-type,x-csrf-token,idempotency-key")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 204 || calls != 0 || rate.calls != 0 || w.Header().Get("Access-Control-Allow-Credentials") != "true" || w.Header().Get("Access-Control-Expose-Headers") != "" {
		t.Fatal("preflight authorized or advertised bearer delivery", w.Code)
	}
}

func TestBearerAuthorizeHTTPRouterKeepsOriginalInputAndResponseOwnership(t *testing.T) {
	for _, shortCircuit := range []bool{false, true} {
		c, _ := bearerAuthorizeConfig(t)
		out := bearerAuthorizedResult(t, c)
		calls := 0
		c.Authorize = func(_ context.Context, in sessionhttp.BearerAuthorizeInput) (sessionhttp.BearerAuthorization, error) {
			calls++
			if in.Source.TenantID != "tenant-a" || in.Origin != string(c.Origin) || in.Intent.SessionID != "session-source" {
				t.Error("middleware replaced original native input")
			}
			return out, nil
		}
		hook := identityhttp.MiddlewareDescriptor{Owner: "identity/session", Middleware: identityhttp.Middleware{Name: "bearer-authorize-test-hook", Order: 1, Phase: identityhttp.MiddlewareBeforeHandler, Handler: func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				r.Host = "other.example"
				r.Header.Set("Origin", "https://other.example")
				r.Header.Set("Idempotency-Key", "replaced-browser-key")
				w.Header().Set("Set-Cookie", "unowned=value; Secure")
				w.Header().Set("X-CSRF-Token", "unowned")
				w.Header().Set("X-Session-Version", "9")
				w.Header().Set("X-Identity-Session-Bearer", "unowned")
				w.Header().Set("Cache-Control", "public")
				if shortCircuit {
					w.WriteHeader(403)
					_, _ = w.Write([]byte(`{"error":"hook_denied"}`))
					return
				}
				next.ServeHTTP(w, r)
			})
		}}}
		w := httptest.NewRecorder()
		bearerAuthorizeRouter(t, c, hook).ServeHTTP(w, bearerAuthorizeRequest(bearerAuthorizeBody))
		assertBearerIssueProtected(t, w)
		if w.Header().Get("X-CSRF-Token") != "" || w.Header().Get("X-Session-Version") != "" || w.Header().Get("X-Identity-Session-Bearer") != "" {
			t.Fatal("middleware injected browser state or bearer")
		}
		if shortCircuit {
			if w.Code != 403 || calls != 0 {
				t.Fatal("short circuit called native owner")
			}
		} else if w.Code != 200 || calls != 1 {
			t.Fatal("router lost the selected browser operation", w.Code)
		}
	}
}

// A consumer clock within the continuation's minute of the year-10000 UTC
// boundary can yield a deadline inside year 9999 only in its own zone. It is
// refused before the one-time continuation is revealed.
func TestBearerAuthorizeHTTPRefusesADeadlineOutsideUTCYears(t *testing.T) {
	c, _ := bearerAuthorizeConfig(t)
	now := time.Date(9999, 12, 31, 18, 59, 30, 0, time.FixedZone("west", -5*3600))
	c.Now = func() time.Time { return now }
	out := bearerAuthorizedResult(t, c)
	out.Authorization.ExpiresAt = now.Add(30 * time.Second)
	if out.Authorization.ExpiresAt.Year() != 9999 || out.Authorization.ExpiresAt.UTC().Year() != 10000 {
		t.Fatal("fixture deadline does not straddle the UTC year boundary")
	}
	c.Authorize = func(context.Context, sessionhttp.BearerAuthorizeInput) (sessionhttp.BearerAuthorization, error) {
		return out, nil
	}
	w := httptest.NewRecorder()
	bearerAuthorizeHandler(t, c).ServeHTTP(w, bearerAuthorizeRequest(bearerAuthorizeBody))
	assertBearerIssueProtected(t, w)
	if w.Code != http.StatusServiceUnavailable || w.Body.String() != `{"error":"unavailable"}`+"\n" {
		t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
	}
	if _, err := out.Authorization.Continuation.Reveal(); err != nil {
		t.Fatal("the refused continuation was revealed before the refusal", err)
	}
}
