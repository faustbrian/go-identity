package passwordhttp_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	passwordhttp "github.com/faustbrian/go-identity/http/password"
	"github.com/faustbrian/go-identity/otp"
	"github.com/faustbrian/go-identity/password"
	"github.com/faustbrian/go-identity/session"
)

// These ports prove transport custody only. Native authorization, original OTP
// consumption, HIBP and transactional creation require the real owner journey.
type firstPasswordOwner struct {
	calls             int
	last              password.KeyedFirstPasswordRequest
	result            password.KeyedFirstPasswordResult
	err               error
	cancel            context.CancelFunc
	passwordUnchanged bool
	codeUnchanged     bool
	during            func()
}

func (o *firstPasswordOwner) SetFirstPassword(ctx context.Context, r password.KeyedFirstPasswordRequest) (password.KeyedFirstPasswordResult, error) {
	if _, ok := ctx.Deadline(); !ok {
		panic("unbounded first password")
	}
	o.calls++
	o.last = r
	_ = r.Password.Use(func(value []byte) error {
		o.passwordUnchanged = string(value) == " synthetic first password "
		return nil
	})
	expectedCode, _ := auth.NewOneTimeCode("123456")
	want, _ := expectedCode.CommandDigest([32]byte{3}, "first-password-http-test-code")
	got, err := r.Code.CommandDigest([32]byte{3}, "first-password-http-test-code")
	o.codeUnchanged = err == nil && got == want
	if o.cancel != nil {
		o.cancel()
	}
	if o.during != nil {
		o.during()
	}
	return o.result, o.err
}

func (*firstPasswordOwner) RecoverFirstPassword(context.Context, identity.RecoveryQuery, authorization.DecisionContext) (password.KeyedFirstPasswordResult, error) {
	panic("transport must not recover or retry")
}

func newFirstPassword(t *testing.T) (*changeFixture, passwordhttp.FirstPasswordConfig, *firstPasswordOwner) {
	t.Helper()
	return newFirstPasswordActive(t, time.Minute)
}

func newFirstPasswordActive(t *testing.T, idle time.Duration) (*changeFixture, passwordhttp.FirstPasswordConfig, *firstPasswordOwner) {
	t.Helper()
	f := newChangeActive(t, session.CredentialBearer, idle)
	spec, err := f.reader.observation.Session.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	spec.Authentication = session.AuthenticationMetadata{Kind: session.AuthenticationOTP}
	provenance, err := session.NewOTPAuthentication(session.OTPAuthenticationSpec{
		CommandID: "AQEBAQEBAQEBAQEBAQEBAQ", SendCommandID: "AgICAgICAgICAgICAgICAg", ChallengeID: "original-login-challenge", AttemptID: "AwMDAwMDAwMDAwMDAwMDAw", IdentifierID: "BAQEBAQEBAQEBAQEBAQEBA", IdentifierKind: identity.IdentifierEmail, IdentifierVersion: 1, VerificationVersion: 1,
		AuthenticatedAt: spec.IssuedAt, ValidUntil: spec.IssuedAt.Add(2 * time.Minute),
	})
	if err != nil {
		t.Fatal(err)
	}
	f.reader.observation.Session, err = session.NewSessionWithOTP(spec, provenance)
	if err != nil {
		t.Fatal(err)
	}
	o := &firstPasswordOwner{result: password.KeyedFirstPasswordResult{CommandID: "BQUFBQUFBQUFBQUFBQUFBQ", Outcome: identity.CommitOutcomeCommitted, CredentialVersion: 1}}
	c := passwordhttp.FirstPasswordConfig{Network: f.config.Network, Sessions: f.config.Sessions, Service: o, Rate: f.config.Rate, PolicyRevision: f.config.PolicyRevision, Now: f.clock.Now, MaximumDuration: time.Second}
	return f, c, o
}

func firstPasswordRequest(f *changeFixture) *http.Request {
	r := changeRequest(f)
	r.URL.Path = "/v1/password/set"
	r.RequestURI = r.URL.RequestURI()
	body := `{"sendCommandID":"BgYGBgYGBgYGBgYGBgYGBg","code":"123456","newPassword":" synthetic first password "}`
	r.Body, r.ContentLength = httpBody(body), int64(len(body))
	return r
}

func serveFirstPassword(t *testing.T, c passwordhttp.FirstPasswordConfig, r *http.Request) *httptest.ResponseRecorder {
	t.Helper()
	h, err := passwordhttp.NewFirstPasswordHandler(c)
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Header().Get("Content-Type") != "application/json" || w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("X-Content-Type-Options") != "nosniff" || w.Header().Get("Set-Cookie") != "" || w.Header().Get("Authorization") != "" || w.Header().Get("X-CSRF-Token") != "" || w.Header().Get("Trailer") != "" {
		t.Fatal("unsafe first-password response")
	}
	for _, secret := range []string{submittedFirstPasswordBearer(r), "123456", "synthetic first password"} {
		if secret != "" && strings.Contains(w.Body.String(), secret) {
			t.Fatal("response disclosed submitted custody")
		}
	}
	return w
}

func submittedFirstPasswordBearer(r *http.Request) string {
	return strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
}

func TestFirstPasswordOriginalEmailOTPCustody(t *testing.T) {
	f, c, o := newFirstPassword(t)
	r := firstPasswordRequest(f)
	r.AddCookie(&http.Cookie{Name: "__Host-identity_session", Value: "ambient-cookie-is-not-authority"})
	w := serveFirstPassword(t, c, r)
	if w.Code != 200 || o.calls != 1 || f.reader.calls != 1 || f.rate.calls != 1 || !o.passwordUnchanged || !o.codeUnchanged {
		t.Fatalf("status=%d native=%d read=%d rate=%d", w.Code, o.calls, f.reader.calls, f.rate.calls)
	}
	kind, id, bearer, err := o.last.Flow.Bindings()
	if err != nil || kind != otp.FlowAuthorizationAuthenticatedSession || id != "session-a" || bearer.Token() != f.wire || o.last.UserID != "user-a" || o.last.TenantID != "tenant-a" || o.last.Network != "198.51.100.7" || o.last.Caller.Request.Subject.Kind != authorization.SubjectUser || o.last.Caller.Request.Subject.ID != "user-a" || o.last.Caller.Request.Action != "identity.password.set" || o.last.Caller.Request.Resource.ID != "user-a" || o.last.SendCommandID != "BgYGBgYGBgYGBgYGBgYGBg" || o.last.Password.Len() != 0 {
		t.Fatal("original source, input or cleanup lost")
	}
	key, _ := identity.NewIdempotencyKey([]byte("original-byte-key"))
	want, _ := key.Digest([32]byte{9})
	got, _ := o.last.IdempotencyKey.Digest([32]byte{9})
	if got != want {
		t.Fatal("original request key changed")
	}
	var out passwordhttp.FirstPasswordResponse
	if json.Unmarshal(w.Body.Bytes(), &out) != nil || !out.Set || out.CredentialVersion != 1 || out.CommitOutcome != "committed" || out.CommandID != o.result.CommandID {
		t.Fatal("committed observation lost")
	}
}

func TestFirstPasswordRejectsMalformedBeforeOwners(t *testing.T) {
	cases := map[string]func(*http.Request){
		"missing key":      func(r *http.Request) { r.Header.Del("Idempotency-Key") },
		"duplicate key":    func(r *http.Request) { r.Header.Add("Idempotency-Key", "original-byte-key") },
		"duplicate bearer": func(r *http.Request) { r.Header.Add("Authorization", r.Header.Get("Authorization")) },
		"cookie only": func(r *http.Request) {
			r.AddCookie(&http.Cookie{Name: "__Host-identity_session", Value: submittedFirstPasswordBearer(r)})
			r.Header.Del("Authorization")
		},
		"csrf alternative": func(r *http.Request) { r.Header.Set("X-CSRF-Token", "alternative") },
		"query":            func(r *http.Request) { r.URL.RawQuery = "userID=other" },
		"trailer":          func(r *http.Request) { r.Trailer = http.Header{"Authorization": []string{"other"}} },
		"wrong method":     func(r *http.Request) { r.Method = http.MethodGet },
		"wrong path":       func(r *http.Request) { r.URL.Path = "/v1/password/alternative" },
		"escaped path":     func(r *http.Request) { r.URL.RawPath = "/v1/password/%73et" },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			f, c, o := newFirstPassword(t)
			r := firstPasswordRequest(f)
			mutate(r)
			w := serveFirstPassword(t, c, r)
			if w.Code < 400 || o.calls != 0 || f.reader.calls != 0 || f.rate.calls != 0 {
				t.Fatal("malformed request reached owner")
			}
		})
	}
	for _, body := range []string{
		`{"sendCommandID":"BgYGBgYGBgYGBgYGBgYGBg","code":"123456","newPassword":"password","tenantID":"other"}`,
		`{"sendCommandID":"BgYGBgYGBgYGBgYGBgYGBg","code":"123456","newPassword":"password","userID":"other"}`,
		`{"sendCommandID":"BgYGBgYGBgYGBgYGBgYGBg","code":"123456","newPassword":"password","caller":{}}`,
		`{"sendCommandID":"BgYGBgYGBgYGBgYGBgYGBg","code":"123456","newPassword":"password","flowID":"other"}`,
		`{"sendCommandID":"BgYGBgYGBgYGBgYGBgYGBg","code":"123456","newPassword":"password","newPassword":"replacement"}`,
		`{"sendCommandID":"not-command","code":"123456","newPassword":"password"}`,
		`{"sendCommandID":"BgYGBgYGBgYGBgYGBgYGBg","code":null,"newPassword":"password"}`,
		`{"sendCommandID":"BgYGBgYGBgYGBgYGBgYGBg","code":"123456","newPassword":""}`,
	} {
		t.Run("body", func(t *testing.T) {
			f, c, o := newFirstPassword(t)
			r := firstPasswordRequest(f)
			r.Body = httpBody(body)
			r.ContentLength = int64(len(body))
			w := serveFirstPassword(t, c, r)
			if w.Code != 400 || o.calls != 0 || f.reader.calls != 0 {
				t.Fatal("untrusted body reached owner")
			}
		})
	}
}

func TestFirstPasswordFailsClosedOnSourceAndRate(t *testing.T) {
	for _, mode := range []string{"wrong-source", "phone-source", "wrong-tenant", "expired-observation", "rate-denied", "rate-outage"} {
		t.Run(mode, func(t *testing.T) {
			f, c, o := newFirstPassword(t)
			switch mode {
			case "wrong-source":
				legacy := newChange(t, session.CredentialBearer)
				spec, _ := f.reader.observation.Session.Bindings()
				legacySpec, _ := legacy.reader.observation.Session.Bindings()
				spec.Authentication = legacySpec.Authentication
				var err error
				f.reader.observation.Session, err = session.NewSession(spec)
				if err != nil {
					t.Fatal(err)
				}
			case "phone-source":
				spec, _ := f.reader.observation.Session.Bindings()
				provenance, _ := f.reader.observation.Session.OTPAuthentication().Bindings()
				provenance.IdentifierKind = identity.IdentifierPhone
				metadata, err := session.NewOTPAuthentication(provenance)
				if err != nil {
					t.Fatal(err)
				}
				f.reader.observation.Session, err = session.NewSessionWithOTP(spec, metadata)
				if err != nil {
					t.Fatal(err)
				}
			case "wrong-tenant":
				c.Network.TenantHosts[0].TenantID = "other"
			case "expired-observation":
				f.reader.observation.ValidUntil = f.clock.Now()
			case "rate-denied":
				f.rate.limited = true
			case "rate-outage":
				f.rate.fail = true
			}
			w := serveFirstPassword(t, c, firstPasswordRequest(f))
			if w.Code < 400 || o.calls != 0 {
				t.Fatal("unavailable source or rate reached mutation")
			}
		})
	}
}

func TestFirstPasswordPreservesDurabilityWithoutSuccess(t *testing.T) {
	for _, tc := range []struct {
		name     string
		outcome  identity.CommitOutcome
		err      error
		version  uint64
		status   int
		observed string
	}{
		{"unknown", identity.CommitOutcomeUnknown, errors.New("synthetic sensitive owner detail"), 0, 503, "unknown"},
		{"committed error", identity.CommitOutcomeCommitted, errors.New("synthetic sensitive owner detail"), 1, 503, "committed"},
		{"not committed", identity.CommitOutcomeNotCommitted, identity.ForbiddenError{}, 0, 403, "not_committed"},
		{"contradictory version", identity.CommitOutcomeCommitted, nil, 2, 503, "committed"},
		{"in progress", identity.CommitOutcomeInProgress, identity.InProgressError{RetryAfter: time.Second}, 0, 409, "in_progress"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, c, o := newFirstPassword(t)
			o.result.Outcome, o.result.CredentialVersion, o.err = tc.outcome, tc.version, tc.err
			w := serveFirstPassword(t, c, firstPasswordRequest(f))
			var out passwordhttp.FirstPasswordResponse
			if w.Code != tc.status || json.Unmarshal(w.Body.Bytes(), &out) != nil || out.Set || out.CredentialVersion != 0 || out.CommitOutcome != tc.observed || out.CommandID != o.result.CommandID || strings.Contains(w.Body.String(), "sensitive") || o.calls != 1 {
				t.Fatalf("unsafe observation: status=%d", w.Code)
			}
		})
	}
	f, c, o := newFirstPassword(t)
	o.result = password.KeyedFirstPasswordResult{Outcome: identity.CommitOutcomeConflict}
	o.err = identity.ConflictError{}
	w := serveFirstPassword(t, c, firstPasswordRequest(f))
	if w.Code != 409 || strings.Contains(w.Body.String(), "commandID") {
		t.Fatal("preparation conflict invented command")
	}
	f, c, o = newFirstPassword(t)
	ctx, cancel := context.WithCancel(t.Context())
	o.cancel = cancel
	r := firstPasswordRequest(f).WithContext(ctx)
	w = serveFirstPassword(t, c, r)
	if w.Code != 503 || strings.Contains(w.Body.String(), `"set":true`) || o.last.Password.Len() != 0 {
		t.Fatal("cancellation delivered success or retained password")
	}
}

func TestFirstPasswordRejectsMissingCompositionAndRedacts(t *testing.T) {
	if h, err := passwordhttp.NewFirstPasswordHandler(passwordhttp.FirstPasswordConfig{}); h != nil || !errors.Is(err, identityhttp.ErrInvalidInput) {
		t.Fatal("missing owners enabled transport")
	}
	_, c, _ := newFirstPassword(t)
	if _, err := json.Marshal(c); err == nil || !strings.Contains(fmt.Sprintf("%#v", c), "redacted") {
		t.Fatal("configuration exported runtime owners")
	}
}

func TestFirstPasswordOriginalSourceCannotRenewAcrossMiddleware(t *testing.T) {
	f, c, o := newFirstPassword(t)
	h, err := passwordhttp.NewFirstPasswordHandlerWithMiddleware(c, []identityhttp.MiddlewareDescriptor{{Owner: "identity/password", Middleware: identityhttp.Middleware{Name: "expire", Phase: identityhttp.MiddlewareBeforeHandler, Order: 1, Handler: func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			s, ok := identityhttp.PipelineValue[passwordhttp.FirstPasswordState](r)
			if !ok {
				t.Fatal("missing typed source custody")
			}
			if tenant, user, ok := s.Principal(); !ok || tenant != "tenant-a" || user != "user-a" {
				t.Fatal("wrong source principal")
			}
			if _, attempted := s.Attempt(); attempted {
				t.Fatal("pre-handler observation claimed invocation")
			}
			if _, err := json.Marshal(s); err == nil || !strings.Contains(fmt.Sprintf("%#v", s), "redacted") {
				t.Fatal("typed state disclosed original custody")
			}
			f.clock.now = f.clock.now.Add(20 * time.Second)
			next.ServeHTTP(w, r)
		})
	}}}})
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, firstPasswordRequest(f))
	if w.Code != 503 || o.calls != 0 || f.reader.calls != 1 || f.rate.calls != 1 {
		t.Fatal("original validity was renewed or bypassed")
	}
}

func TestFirstPasswordMiddlewareCannotEmitCredentialChannelsOrRepeat(t *testing.T) {
	f, c, o := newFirstPassword(t)
	h, err := passwordhttp.NewFirstPasswordHandlerWithMiddleware(c, []identityhttp.MiddlewareDescriptor{{Owner: "identity/password", Middleware: identityhttp.Middleware{Name: "output", Phase: identityhttp.MiddlewareBeforeHandler, Order: 1, Handler: func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Set-Cookie", "forbidden-cookie")
			w.Header().Set("Authorization", "forbidden-bearer")
			w.Header().Set("X-CSRF-Token", "forbidden-csrf")
			w.Header().Set("Trailer", "Authorization")
			next.ServeHTTP(w, r)
			next.ServeHTTP(w, r)
			w.Header().Set(http.TrailerPrefix+"Authorization", "late-bearer")
		})
	}}}})
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, firstPasswordRequest(f))
	if w.Code != 200 || o.calls != 1 || o.last.Password.Len() != 0 {
		t.Fatal("middleware repeated native work or retained password")
	}
	for name := range w.Result().Header {
		if strings.EqualFold(name, "Set-Cookie") || strings.EqualFold(name, "Authorization") || strings.EqualFold(name, "X-CSRF-Token") || strings.EqualFold(name, "Trailer") || strings.HasPrefix(name, http.TrailerPrefix) {
			t.Fatal("middleware emitted credential channel")
		}
	}
}

func TestFirstPasswordHistoricalLoginOTPExpiryIsNotRenewedOrRequired(t *testing.T) {
	f, c, o := newFirstPassword(t)
	spec, _ := f.reader.observation.Session.Bindings()
	provenance, _ := f.reader.observation.Session.OTPAuthentication().Bindings()
	provenance.ValidUntil = spec.IssuedAt.Add(30 * time.Second)
	metadata, err := session.NewOTPAuthentication(provenance)
	if err != nil {
		t.Fatal(err)
	}
	f.reader.observation.Session, err = session.NewSessionWithOTP(spec, metadata)
	if err != nil {
		t.Fatal(err)
	}
	w := serveFirstPassword(t, c, firstPasswordRequest(f))
	if w.Code != 200 || o.calls != 1 {
		t.Fatal("historical login-code expiry replaced original current session lifetime")
	}
}

func FuzzFirstPasswordClosedBody(f *testing.F) {
	for _, body := range []string{`{}`, `{"tenantID":"other"}`, `{"sendCommandID":"BgYGBgYGBgYGBgYGBgYGBg","code":"123456","newPassword":" synthetic first password "}`, `{"sendCommandID":"BgYGBgYGBgYGBgYGBgYGBg","code":"123456","newPassword":"a","newPassword":"b"}`} {
		f.Add(body)
	}
	f.Fuzz(func(t *testing.T, body string) {
		if len(body) > 8192 {
			t.Skip()
		}
		fixture, c, o := newFirstPassword(t)
		r := firstPasswordRequest(fixture)
		r.Body = httpBody(body)
		r.ContentLength = int64(len(body))
		w := serveFirstPassword(t, c, r)
		if o.calls > 1 || o.last.Password.Len() != 0 || w.Code < 200 || w.Code > 599 {
			t.Fatal("unbounded invocation, custody or response")
		}
	})
}

// The keyed owner's preparation proof denial is a 403 denial; a dependency
// failure stays 503, and neither reports a password set.
func TestFirstPasswordMapsProofDenialAndOutage(t *testing.T) {
	for err, status := range map[error]int{identity.ProofDeniedError{}: http.StatusForbidden, identity.UnavailableError{}: http.StatusServiceUnavailable} {
		f, c, o := newFirstPassword(t)
		o.result, o.err = password.KeyedFirstPasswordResult{}, err
		w := serveFirstPassword(t, c, firstPasswordRequest(f))
		var out passwordhttp.FirstPasswordResponse
		if w.Code != status || json.Unmarshal(w.Body.Bytes(), &out) != nil || out.Set || out.CredentialVersion != 0 || o.calls != 1 {
			t.Fatal("first-password proof denial or outage misclassified", err, w.Code)
		}
	}
}
