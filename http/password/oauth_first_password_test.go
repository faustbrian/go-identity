package passwordhttp_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	passwordhttp "github.com/faustbrian/go-identity/http/password"
	"github.com/faustbrian/go-identity/password"
	"github.com/faustbrian/go-identity/session"
	openapi "github.com/faustbrian/go-openapi/v2"
	"github.com/faustbrian/go-openapi/v2/parse"
	"github.com/faustbrian/go-openapi/v2/validate"
)

// These ports prove transport conservation, not native proof authentication,
// HIBP, transactional consumption or PostgreSQL recovery.
type oauthFirstPasswordOwner struct {
	calls, reads, recoveries int
	last                     password.KeyedOAuthFirstPasswordRequest
	record                   auth.SignedReauthenticationRecord
	result                   password.OAuthFirstPasswordResult
	err, lookupErr           error
	passwordUnchanged        bool
	onRead                   func()
	onSet                    func()
}

type oauthFirstPasswordScopedOwner struct {
	*oauthFirstPasswordOwner
	tenant    identity.TenantID
	user      identity.UserID
	sessionID string
}

func (o *oauthFirstPasswordScopedOwner) LookupFirstPasswordReauthentication(ctx context.Context, tenant identity.TenantID, user identity.UserID, sessionID string, proof auth.ProofID) (auth.SignedReauthenticationRecord, error) {
	o.tenant, o.user, o.sessionID = tenant, user, sessionID
	return o.Reauthentication(ctx, proof)
}

func (o *oauthFirstPasswordOwner) Reauthentication(ctx context.Context, id auth.ProofID) (auth.SignedReauthenticationRecord, error) {
	if _, ok := ctx.Deadline(); !ok {
		panic("unbounded original proof lookup")
	}
	o.reads++
	if o.onRead != nil {
		o.onRead()
	}
	if id != o.record.Proof.Proof.ID {
		return auth.SignedReauthenticationRecord{}, auth.ErrInvalidProof
	}
	return o.record, o.lookupErr
}

func (o *oauthFirstPasswordOwner) Set(ctx context.Context, r password.KeyedOAuthFirstPasswordRequest) (password.OAuthFirstPasswordResult, error) {
	if _, ok := ctx.Deadline(); !ok {
		panic("unbounded native first-password call")
	}
	o.calls++
	o.last = r
	_ = r.Password.Use(func(raw []byte) error {
		o.passwordUnchanged = string(raw) == " synthetic OAuth first password "
		return nil
	})
	if o.onSet != nil {
		o.onSet()
	}
	return o.result, o.err
}

func (o *oauthFirstPasswordOwner) Recover(context.Context, identity.RecoveryQuery, authorization.DecisionContext) (password.OAuthFirstPasswordResult, error) {
	o.recoveries++
	panic("transport must not manufacture durable recovery")
}

func newOAuthFirstPassword(t *testing.T) (*changeFixture, passwordhttp.OAuthFirstPasswordConfig, *oauthFirstPasswordOwner) {
	t.Helper()
	return newOAuthFirstPasswordActive(t, time.Minute)
}

func newOAuthFirstPasswordActive(t *testing.T, idle time.Duration) (*changeFixture, passwordhttp.OAuthFirstPasswordConfig, *oauthFirstPasswordOwner) {
	t.Helper()
	f := newChangeActive(t, session.CredentialCookie, idle)
	spec, err := f.reader.observation.Session.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	spec.Authentication.Proof.Method = "oauth"
	spec.Authentication.CredentialID = "original-provider-account"
	f.reader.observation.Session, err = session.NewSession(spec)
	if err != nil {
		t.Fatal(err)
	}
	proof := f.work.proof
	proof.Proof.Method, proof.Action = "oauth", "identity.password.set"
	o := &oauthFirstPasswordOwner{record: auth.SignedReauthenticationRecord{Proof: proof, CredentialID: spec.Authentication.CredentialID, CredentialVersion: spec.Authentication.CredentialVersion}, result: password.OAuthFirstPasswordResult{CommandID: "BQUFBQUFBQUFBQUFBQUFBQ", Outcome: identity.CommitOutcomeCommitted, CredentialVersion: 1}}
	c := passwordhttp.OAuthFirstPasswordConfig{Network: f.config.Network, Sessions: f.config.Sessions, Proofs: o, Service: o, Rate: f.config.Rate, Cookie: f.config.Cookie, Origin: "https://tenant.example", PolicyRevision: 1, Now: f.clock.Now, MaximumDuration: time.Second}
	return f, c, o
}

func oauthFirstPasswordRequest(f *changeFixture) *http.Request {
	r := changeRequest(f)
	r.URL.Path = "/v1/password/set"
	r.RequestURI = r.URL.RequestURI()
	body := `{"proofID":"abcdefghijklmnopqrstuv","newPassword":" synthetic OAuth first password "}`
	r.Body, r.ContentLength = httpBody(body), int64(len(body))
	return r
}

func serveOAuthFirstPassword(t *testing.T, c passwordhttp.OAuthFirstPasswordConfig, r *http.Request) *httptest.ResponseRecorder {
	t.Helper()
	h, err := passwordhttp.NewOAuthFirstPasswordHandler(c)
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("X-Content-Type-Options") != "nosniff" || w.Header().Get("Content-Type") != "application/json" || w.Header().Get("Set-Cookie") != "" || w.Header().Get("X-CSRF-Token") != "" || w.Header().Get("Authorization") != "" || w.Header().Get("Trailer") != "" {
		t.Fatal("OAuth first-password response exposed credential channels")
	}
	return w
}

func TestOAuthFirstPasswordPassesPrimaryScopeToSelectedProofReader(t *testing.T) {
	f, c, owner := newOAuthFirstPassword(t)
	scoped := &oauthFirstPasswordScopedOwner{oauthFirstPasswordOwner: owner}
	c.ScopedProofs = scoped
	if _, err := passwordhttp.NewOAuthFirstPasswordHandler(c); err == nil {
		t.Fatal("wire configuration accepted two independent proof readers")
	}
	c.Proofs = nil
	if out := serveOAuthFirstPassword(t, c, oauthFirstPasswordRequest(f)); out.Code != http.StatusOK {
		t.Fatal("the selected original browser did not reach the native owner", out.Code)
	}
	b, err := f.reader.observation.Session.Bindings()
	if err != nil || scoped.tenant != b.TenantID || scoped.user != b.UserID || scoped.sessionID != b.SessionID || owner.reads != 1 || owner.calls != 1 {
		t.Fatal("lookup did not use the exact primary tenant, user and original session", err)
	}
	owner.lookupErr = auth.ErrInvalidProof
	if out := serveOAuthFirstPassword(t, c, oauthFirstPasswordRequest(f)); out.Code != http.StatusForbidden || owner.reads != 2 || owner.calls != 1 {
		t.Fatal("missing scoped proof fell back or invoked native Set", out.Code)
	}
}

func TestOAuthFirstPasswordHTTPOriginalCookieAndMetadataOnlyHandoff(t *testing.T) {
	f, c, o := newOAuthFirstPassword(t)
	r := oauthFirstPasswordRequest(f)
	w := serveOAuthFirstPassword(t, c, r)
	if w.Code != 200 || o.calls != 1 || o.reads != 1 || o.recoveries != 0 || f.reader.calls != 1 || f.rate.calls != 1 || !o.passwordUnchanged {
		t.Fatalf("status=%d native=%d proof=%d primary=%d rate=%d", w.Code, o.calls, o.reads, f.reader.calls, f.rate.calls)
	}
	if o.last.TenantID != "tenant-a" || o.last.UserID != "user-a" || o.last.Session.Token() != f.wire || o.last.Origin != "https://tenant.example" || o.last.Network != "198.51.100.7" || o.last.Proof != o.record.Proof || o.last.Caller.Request.Action != "identity.password.set" || o.last.Caller.Request.Subject.ID != "user-a" || o.last.Caller.Request.Resource.ID != "user-a" || o.last.Password.Len() != 0 {
		t.Fatal("original custody, trusted actor or cleanup changed")
	}
	wantKey, _ := identity.NewIdempotencyKey([]byte("original-byte-key"))
	want, _ := wantKey.Digest([32]byte{9})
	got, _ := o.last.IdempotencyKey.Digest([32]byte{9})
	if want != got {
		t.Fatal("original request key changed")
	}
	var out passwordhttp.FirstPasswordResponse
	if json.Unmarshal(w.Body.Bytes(), &out) != nil || !out.Set || out.CommitOutcome != "committed" || out.CredentialVersion != 1 || out.CommandID != o.result.CommandID {
		t.Fatal("original committed metadata lost")
	}
	for _, sensitive := range []string{f.wire, r.Header.Get("X-CSRF-Token"), string(o.record.Proof.Proof.ID), "synthetic OAuth first password"} {
		if strings.Contains(w.Body.String(), sensitive) {
			t.Fatal("response disclosed original custody")
		}
	}
}

func TestOAuthFirstPasswordHTTPRejectsUnsupportedInputBeforeOwners(t *testing.T) {
	cases := map[string]func(*http.Request){
		"bearer alternative": func(r *http.Request) { r.Header.Set("Authorization", "Bearer alternative") },
		"missing cookie":     func(r *http.Request) { r.Header.Del("Cookie") },
		"duplicate key":      func(r *http.Request) { r.Header.Add("Idempotency-Key", "same") },
		"missing key":        func(r *http.Request) { r.Header.Del("Idempotency-Key") },
		"missing csrf":       func(r *http.Request) { r.Header.Del("X-CSRF-Token") },
		"foreign origin":     func(r *http.Request) { r.Header.Set("Origin", "https://foreign.invalid") },
		"query alternative":  func(r *http.Request) { r.URL.RawQuery = "proofID=other" },
		"signed proof body": func(r *http.Request) {
			body := `{"proofID":"abcdefghijklmnopqrstuv","newPassword":"password","proof":{"subject":"other"}}`
			r.Body, r.ContentLength = httpBody(body), int64(len(body))
		},
		"OTP source body": func(r *http.Request) {
			body := `{"sendCommandID":"BgYGBgYGBgYGBgYGBgYGBg","code":"123456","newPassword":"password"}`
			r.Body, r.ContentLength = httpBody(body), int64(len(body))
		},
		"duplicate body field": func(r *http.Request) {
			body := `{"proofID":"abcdefghijklmnopqrstuv","proofID":"abcdefghijklmnopqrstuv","newPassword":"password"}`
			r.Body, r.ContentLength = httpBody(body), int64(len(body))
		},
	}
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			f, c, o := newOAuthFirstPassword(t)
			r := oauthFirstPasswordRequest(f)
			change(r)
			w := serveOAuthFirstPassword(t, c, r)
			if w.Code < 400 || o.calls != 0 || o.reads != 0 || f.reader.calls != 0 || f.rate.calls != 0 {
				t.Fatal("unsupported transport input reached native owners")
			}
		})
	}
}

func TestOAuthFirstPasswordHTTPPreservesAmbiguityWithoutRetry(t *testing.T) {
	for _, outcome := range []identity.CommitOutcome{identity.CommitOutcomeCommitted, identity.CommitOutcomeUnknown, identity.CommitOutcomeNotCommitted, identity.CommitOutcomeConflict, identity.CommitOutcomeInProgress} {
		t.Run(fmt.Sprint(outcome), func(t *testing.T) {
			f, c, o := newOAuthFirstPassword(t)
			o.result.Outcome, o.err = outcome, errors.New("private native failure")
			w := serveOAuthFirstPassword(t, c, oauthFirstPasswordRequest(f))
			var out passwordhttp.FirstPasswordResponse
			if w.Code != 503 || json.Unmarshal(w.Body.Bytes(), &out) != nil || out.Set || out.CredentialVersion != 0 || out.CommandID != o.result.CommandID || o.calls != 1 || o.reads != 1 || o.recoveries != 0 || o.last.Password.Len() != 0 || strings.Contains(w.Body.String(), "private") {
				t.Fatal("transport invented commitment, retry or recovery")
			}
		})
	}
}

func TestOAuthFirstPasswordHTTPRejectsExpiredObservationAndForeignProof(t *testing.T) {
	for _, change := range []func(*changeFixture, *oauthFirstPasswordOwner){
		func(f *changeFixture, o *oauthFirstPasswordOwner) {
			o.onRead = func() { f.clock.now = f.clock.now.Add(time.Minute) }
		},
		func(_ *changeFixture, o *oauthFirstPasswordOwner) { o.record.Proof.Proof.Subject = "foreign" },
		func(_ *changeFixture, o *oauthFirstPasswordOwner) { o.record.Proof.SessionID = "foreign" },
		func(_ *changeFixture, o *oauthFirstPasswordOwner) { o.lookupErr = auth.ErrInvalidProof },
	} {
		f, c, o := newOAuthFirstPassword(t)
		change(f, o)
		w := serveOAuthFirstPassword(t, c, oauthFirstPasswordRequest(f))
		if w.Code < 400 || o.calls != 0 || o.reads != 1 {
			t.Fatal("stale primary observation or foreign proof reached mutation")
		}
	}
}

func TestOAuthFirstPasswordHTTPRequiresExplicitComposition(t *testing.T) {
	if h, err := passwordhttp.NewOAuthFirstPasswordHandler(passwordhttp.OAuthFirstPasswordConfig{}); h != nil || !errors.Is(err, identityhttp.ErrInvalidInput) {
		t.Fatal("unconfigured OAuth first-password profile was enabled")
	}
	_, c, _ := newOAuthFirstPassword(t)
	if _, err := json.Marshal(c); !errors.Is(err, password.ErrSensitiveSerialization) || !strings.Contains(fmt.Sprintf("%#v", c), "redacted") {
		t.Fatal("OAuth configuration exported borrowed owners")
	}
}

func TestOAuthFirstPasswordHTTPRetainsOriginalValidityAcrossTypedHooks(t *testing.T) {
	f, c, o := newOAuthFirstPassword(t)
	h, err := passwordhttp.NewOAuthFirstPasswordHandlerWithMiddleware(c, []identityhttp.MiddlewareDescriptor{{Owner: "identity/password", Middleware: identityhttp.Middleware{Name: "expire-original", Phase: identityhttp.MiddlewareBeforeHandler, Order: 1, Handler: func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			state, ok := identityhttp.PipelineValue[passwordhttp.OAuthFirstPasswordState](r)
			if !ok {
				t.Fatal("missing typed OAuth custody")
			}
			if tenant, user, ok := state.Principal(); !ok || tenant != "tenant-a" || user != "user-a" {
				t.Fatal("typed hook received different primary subject")
			}
			if _, attempted := state.Attempt(); attempted {
				t.Fatal("pre-handler observation claimed a native call")
			}
			if _, err := json.Marshal(state); !errors.Is(err, password.ErrSensitiveSerialization) || !strings.Contains(fmt.Sprintf("%#v", state), "redacted") {
				t.Fatal("typed hook state exported original custody")
			}
			f.clock.now = f.clock.now.Add(time.Minute)
			next.ServeHTTP(w, r)
		})
	}}}})
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, oauthFirstPasswordRequest(f))
	if w.Code != 503 || o.calls != 0 || o.reads != 0 || f.reader.calls != 1 || f.rate.calls != 1 {
		t.Fatal("typed middleware renewed original observation")
	}
}

func TestOAuthFirstPasswordHTTPNativeCancellationDoesNotClaimSuccess(t *testing.T) {
	f, c, o := newOAuthFirstPassword(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	o.onSet = cancel
	w := serveOAuthFirstPassword(t, c, oauthFirstPasswordRequest(f).WithContext(ctx))
	var out passwordhttp.FirstPasswordResponse
	if w.Code != 503 || json.Unmarshal(w.Body.Bytes(), &out) != nil || out.Set || out.CredentialVersion != 0 || out.CommitOutcome != "committed" || o.calls != 1 || o.recoveries != 0 || o.last.Password.Len() != 0 {
		t.Fatal("transport cancellation hid original commitment or invented success/recovery")
	}
}

func TestOAuthFirstPasswordHTTPRejectsUnsupportedPrimaryAndRateFailure(t *testing.T) {
	for name, change := range map[string]func(*changeFixture){
		"password primary": func(f *changeFixture) {
			spec, err := f.reader.observation.Session.Bindings()
			if err != nil {
				t.Fatal(err)
			}
			spec.Authentication.Proof.Method = "password"
			f.reader.observation.Session, err = session.NewSession(spec)
			if err != nil {
				t.Fatal(err)
			}
		},
		"rate unknown": func(f *changeFixture) { f.rate.fail = true },
		"rate denied":  func(f *changeFixture) { f.rate.limited = true },
	} {
		t.Run(name, func(t *testing.T) {
			f, c, o := newOAuthFirstPassword(t)
			change(f)
			w := serveOAuthFirstPassword(t, c, oauthFirstPasswordRequest(f))
			if w.Code < 400 || o.calls != 0 || o.reads != 0 || f.reader.calls != 1 {
				t.Fatal("unsupported primary or failed rate admission reached proof/native work")
			}
		})
	}
}

func TestOAuthFirstPasswordFeatureUsesActualHandlerConfiguration(t *testing.T) {
	for _, scenario := range []string{"success", "unknown", "committed-error", "native-denial", "conflict", "busy", "missing-cookie", "bearer-alternative", "missing-csrf", "origin", "duplicate-key"} {
		t.Run(scenario, func(t *testing.T) {
			f, c, o := newOAuthFirstPassword(t)
			feature, err := passwordhttp.NewOAuthFirstPasswordFeature(c)
			if err != nil {
				t.Fatal("actual OAuth feature configuration rejected", err)
			}
			ops, err := identityhttp.NewOperationDescriptors(identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
			policy := identityhttp.CSRFPolicy{Mode: identityhttp.CSRFSessionState, TokenHeader: "X-CSRF-Token", RefererFallback: identityhttp.RefererFallbackDeny}
			if err != nil || len(ops) != 1 || ops[0].Record.OperationID != "identity.password.set" || ops[0].Record.Idempotency != "keyed" || ops[0].Record.CSRFOrigin != policy || ops[0].Wire == nil || o.calls != 0 || o.reads != 0 || f.reader.calls != 0 || f.rate.calls != 0 {
				t.Fatal("actual feature changed selection or performed construction IO", err)
			}
			h, doc, err := identityhttp.NewRouter(identityhttp.TransportPolicy{Network: c.Network, HandlerTimeout: c.MaximumDuration, Document: identityhttp.DocumentConfig{Title: "Identity", Version: "1"}}, ops, nil)
			if err != nil {
				t.Fatal("actual OAuth feature route/wire rejected", err)
			}
			r := oauthFirstPasswordRequest(f)
			want, media := 200, "application/json"
			switch scenario {
			case "unknown":
				o.result.Outcome, o.result.CredentialVersion, o.err = identity.CommitOutcomeUnknown, 0, context.DeadlineExceeded
				want = 503
			case "committed-error":
				o.err = context.DeadlineExceeded
				want = 503
			case "native-denial":
				o.result.Outcome, o.result.CredentialVersion, o.err = identity.CommitOutcomeNotCommitted, 0, identity.ForbiddenError{}
				want = 403
			case "conflict":
				o.result.CommandID, o.result.Outcome, o.result.CredentialVersion, o.err = "", identity.CommitOutcomeConflict, 0, identity.ConflictError{}
				want = 409
			case "busy":
				o.result.Outcome, o.result.CredentialVersion, o.err = identity.CommitOutcomeInProgress, 0, identity.InProgressError{RetryAfter: time.Second}
				want = 409
			case "missing-cookie":
				r.Header.Del("Cookie")
				want = 400
			case "bearer-alternative":
				r.Header.Set("Authorization", "Bearer alternative")
				want = 400
			case "missing-csrf":
				r.Header.Del("X-CSRF-Token")
				want = 403
			case "origin":
				r.Header.Set("Origin", "https://foreign.invalid")
				want, media = 403, "text/plain"
			case "duplicate-key":
				r.Header.Add("Idempotency-Key", "same")
				want = 400
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != want || !strings.HasPrefix(w.Header().Get("Content-Type"), media) || w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("X-Content-Type-Options") != "nosniff" || w.Header().Get("Set-Cookie") != "" || w.Header().Get("X-CSRF-Token") != "" || o.recoveries != 0 || o.calls > 1 {
				t.Fatalf("wrong original selected outcome: status=%d native=%d proof=%d", w.Code, o.calls, o.reads)
			}
			parsed, err := openapi.ParseJSON(t.Context(), bytes.NewReader(doc.JSON()), parse.DefaultLimits())
			if err != nil {
				t.Fatal(err)
			}
			schema := parsed.Raw()
			for _, key := range []string{"paths", "/v1/password/set", "post", "responses", strconv.Itoa(w.Code), "content", media, "schema"} {
				var ok bool
				schema, ok = schema.Lookup(key)
				if !ok {
					t.Fatal("actual selected response has no wire schema", key)
				}
			}
			body := w.Body.Bytes()
			if media == "text/plain" {
				body, _ = json.Marshal(w.Body.String())
			}
			instance, err := parse.JSON(t.Context(), bytes.NewReader(body), parse.DefaultLimits())
			if err != nil {
				t.Fatal(err)
			}
			report, err := validate.SchemaInstance(t.Context(), parsed, schema, instance, validate.InstanceOptions{Direction: validate.DirectionResponse})
			if err != nil || !report.Valid() {
				t.Fatal("actual OAuth response disagrees with feature wire", err, report.Diagnostics())
			}
		})
	}
}

func TestOAuthFirstPasswordFeaturePreservesTypedHooksAndExclusiveSelection(t *testing.T) {
	f, c, o := newOAuthFirstPassword(t)
	observed := false
	middleware := []identityhttp.MiddlewareDescriptor{{Owner: "identity/password", Middleware: identityhttp.Middleware{Name: "observe-original", Phase: identityhttp.MiddlewareBeforeHandler, Order: 1, Handler: func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			state, ok := identityhttp.PipelineValue[passwordhttp.OAuthFirstPasswordState](r)
			if !ok {
				t.Fatal("actual feature lost typed OAuth source state")
			}
			_, observed = state.Attempt()
			if observed {
				t.Fatal("before-handler hook reported prior native work")
			}
			observed = true
			next.ServeHTTP(w, r)
		})
	}}}}
	feature, err := passwordhttp.NewOAuthFirstPasswordFeatureWithMiddleware(c, middleware)
	if err != nil {
		t.Fatal(err)
	}
	h, err := identityhttp.NewSelectedHandler(identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, oauthFirstPasswordRequest(f))
	if w.Code != 200 || !observed || o.calls != 1 || o.reads != 1 || o.last.Password.Len() != 0 {
		t.Fatal("actual selected feature replaced handler stages or custody")
	}
	_, otpConfig, _ := newFirstPassword(t)
	otpFeature, err := passwordhttp.NewFirstPasswordFeature(otpConfig)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := identityhttp.NewSelectedHandler(identityhttp.FeatureServices{Features: []identityhttp.Feature{feature, otpFeature}}); err == nil {
		t.Fatal("two independent profiles acquired the same owner/route")
	}
	disabled, err := identityhttp.NewSelectedHandler(identityhttp.FeatureServices{})
	if err != nil {
		t.Fatal(err)
	}
	w = httptest.NewRecorder()
	disabled.ServeHTTP(w, oauthFirstPasswordRequest(f))
	if w.Code != 404 || o.calls != 1 {
		t.Fatal("omitted feature exposed the OAuth first-password route")
	}
}

// The keyed owner's preparation proof denial is a 403 denial; a dependency
// failure stays 503, and neither reports a password set.
func TestOAuthFirstPasswordMapsProofDenialAndOutage(t *testing.T) {
	for err, status := range map[error]int{identity.ProofDeniedError{}: http.StatusForbidden, identity.UnavailableError{}: http.StatusServiceUnavailable} {
		f, c, o := newOAuthFirstPassword(t)
		o.result, o.err = password.OAuthFirstPasswordResult{}, err
		w := serveOAuthFirstPassword(t, c, oauthFirstPasswordRequest(f))
		if w.Code != status || strings.Contains(w.Body.String(), `"set":true`) {
			t.Fatal("OAuth first-password proof denial or outage misclassified", err, w.Code)
		}
	}
}
