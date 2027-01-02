package passkeyhttp

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v3"
	identity "github.com/faustbrian/go-identity"
	passkey "github.com/faustbrian/go-passkey"
)

// A zero or unauthenticated state names no principal.
func TestStatesNameNoPrincipalWithoutAnAuthenticatedSession(t *testing.T) {
	for name, principal := range map[string]func() (identity.TenantID, identity.UserID, bool){
		"registration":                     RegistrationState{}.Principal,
		"update":                           UpdateState{}.Principal,
		"delete":                           DeleteState{}.Principal,
		"inventory":                        InventoryState{}.Principal,
		"session update":                   SessionUpdateState{}.Principal,
		"session deletion":                 SessionDeletionState{}.Principal,
		"session enroll":                   SessionEnrollmentState{}.Principal,
		"unauthenticated registration":     RegistrationState{&registrationState{}}.Principal,
		"unauthenticated update":           UpdateState{&updateState{}}.Principal,
		"unauthenticated delete":           DeleteState{&deleteState{}}.Principal,
		"unauthenticated session update":   SessionUpdateState{&sessionUpdateState{}}.Principal,
		"unauthenticated session deletion": SessionDeletionState{value: func() *sessionDeletionState { return &sessionDeletionState{} }}.Principal,
		"unauthenticated session enroll":   SessionEnrollmentState{value: func() *sessionEnrollmentState { return &sessionEnrollmentState{} }}.Principal,
	} {
		if tenant, user, ok := principal(); ok || tenant != "" || user != "" {
			t.Fatal("a state without an authenticated session named a principal", name)
		}
	}
}

// Signin ingress refuses another path, a non-POST method, a cancelled
// request and, on a CAPTCHA-protected options route, the CAPTCHA profile.
func TestSigninIngressRefusesForeignRequests(t *testing.T) {
	for name, tc := range map[string]struct {
		captcha bool
		mutate  func(*http.Request) *http.Request
		status  int
	}{
		"other path": {mutate: func(r *http.Request) *http.Request {
			r.URL.Path = "/v1/passkey/other"
			r.RequestURI = r.URL.RequestURI()
			return r
		}, status: 404},
		"get": {mutate: func(r *http.Request) *http.Request { r.Method = http.MethodGet; return r }, status: 405},
		"cancelled": {mutate: func(r *http.Request) *http.Request {
			ctx, cancel := context.WithCancel(r.Context())
			cancel()
			return r.WithContext(ctx)
		}, status: 503},
		"captcha options": {captcha: true, status: 400},
	} {
		t.Run(name, func(t *testing.T) {
			c, owner, flow, device := scriptedSigninFixture(t)
			var captcha SigninCaptchaService
			if tc.captcha {
				captcha = refusingCaptcha{}
			}
			h, err := newSigninHandler(c, nil, false, captcha)
			if err != nil {
				t.Fatal(err)
			}
			r := signinRequest("signin-options", signinIdentifiedWire, flow, device)
			if tc.mutate != nil {
				r = tc.mutate(r)
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != tc.status || owner.deniedSignin.options != 0 {
				t.Fatal("a foreign signin request reached native options", w.Code, w.Body.String())
			}
		})
	}
}

type refusingCaptcha struct{}

func (refusingCaptcha) SigninWithCaptcha(context.Context, passkey.SigninCompletion, []byte) (passkey.SigninResult, error) {
	return passkey.SigninResult{}, identity.ForbiddenError{}
}

func (refusingCaptcha) DiscoverableSigninWithCaptcha(context.Context, passkey.DiscoverableSigninCompletion, []byte) (passkey.SigninResult, error) {
	return passkey.SigninResult{}, identity.ForbiddenError{}
}

// The protected pipeline rebinds real middleware and writes a 200 for a
// handler that wrote nothing.
func TestProtectedPipelineRebindsAndDefaultsStatus(t *testing.T) {
	c, _, _, _ := signinFixture(t)
	h, err := NewSigninOptionsHandler(c)
	if err != nil {
		t.Fatal(err)
	}
	rebound, err := h.(*protectedPipeline).WithOperationMiddleware(nil)
	if err != nil || rebound == nil {
		t.Fatal("a real pipeline refused empty middleware", err)
	}
	silent := &protectedPipeline{pipeline: http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}), maximum: time.Second}
	w := httptest.NewRecorder()
	silent.ServeHTTP(w, httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/", nil))
	if w.Code != http.StatusOK || w.Body.Len() != 0 {
		t.Fatal("a silent handler produced an unexpected status", w.Code)
	}
}

// Sessions that lapse between phases stop registration and enrollment before
// native work, and an inventory read lapsing at authentication is refused.
func TestLapsingSessionsStopBeforeNativeWork(t *testing.T) {
	for _, fresh := range []int{2, 3} {
		c, owner, _, cookie, device, csrf := scriptedRegistrationFixture(t)
		c.Now = steppedClock(c.Now(), fresh)
		h, err := NewRegistrationOptionsHandler(c)
		if err != nil {
			t.Fatal(err)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, registrationRequest("register-options", registrationOptionsWire, cookie, device, csrf))
		if w.Code != http.StatusServiceUnavailable || owner.deniedEnrollment.options != 0 {
			t.Fatal("a lapsing registration reached native options", fresh, w.Code, w.Body.String())
		}
	}
	e, enroll, _, cookie, csrf := sessionEnrollmentFixture(t)
	e.Now = steppedClock(e.Now(), 2)
	h, err := NewSessionEnrollmentOptionsHandler(e)
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, enrollmentRequest("register-options", enrollmentAssertionWire, cookie, csrf))
	if w.Code != http.StatusServiceUnavailable || enroll.assertions != 0 {
		t.Fatal("a lapsing enrollment reached native options", w.Code, w.Body.String())
	}
	i, list, _, listCookie := inventoryFixture(t)
	i.Now = steppedClock(i.Now(), 0)
	h, err = NewListHandler(i)
	if err != nil {
		t.Fatal(err)
	}
	w = httptest.NewRecorder()
	h.ServeHTTP(w, listRequest(listCookie, ""))
	if w.Code != http.StatusServiceUnavailable || list.calls != 0 {
		t.Fatal("a lapsed list session reached the native read", w.Code, w.Body.String())
	}
}

// Committed signin and signup completions deliver the native session through
// the shared passkey session delivery.
func TestCompletionsDeliverTheIssuedPasskeySession(t *testing.T) {
	const command = identity.CommandID("AAAAAAAAAAAAAAAAAAAAAg")
	t.Run("signin", func(t *testing.T) {
		c, owner, flow, device := scriptedSigninFixture(t)
		now := c.Now()
		c.Now = func() time.Time { return now }
		owner.source = &passkey.CeremonyRateSource{CeremonyID: "AAAAAAAAAAAAAAAAAAAAAw", Kind: passkey.RateSourceIdentifier, Identifier: "person@example.invalid", Lifetime: 5 * time.Minute}
		issued, csrf := passkeyIssue(t, c.SessionCookie, now, func(s *issuedSessionSpec) { s.command, s.proof.ID = command, auth.ProofID(command) })
		owner.signin = &passkey.SigninResult{Session: issued, CSRF: csrf}
		h, err := NewSigninVerifyHandler(c)
		if err != nil {
			t.Fatal(err)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, signinRequest("signin-verify", `{"mode":"identified","flowID":"AAAAAAAAAAAAAAAAAAAAAQ","identifier":"person@example.invalid","commandID":"AAAAAAAAAAAAAAAAAAAAAg","ceremonyID":"AAAAAAAAAAAAAAAAAAAAAw","response":{}}`, flow, device))
		if w.Code != http.StatusOK || owner.completions != 1 || w.Header().Get("Set-Cookie") == "" || w.Header().Get("X-CSRF-Token") == "" || !deliveredSignin(w.Body.Bytes(), command, false) {
			t.Fatal("a committed signin was not delivered", w.Code, w.Body.String())
		}
	})
	t.Run("discoverable signin", func(t *testing.T) {
		c, owner, flow, device := scriptedSigninFixture(t)
		c.Discoverable = true
		now := c.Now()
		c.Now = func() time.Time { return now }
		owner.source = &passkey.CeremonyRateSource{CeremonyID: "AAAAAAAAAAAAAAAAAAAAAw", Kind: passkey.RateSourceAnonymousFlow, AnonymousFlowID: "AAAAAAAAAAAAAAAAAAAAAQ", Lifetime: 5 * time.Minute}
		issued, csrf := passkeyIssue(t, c.SessionCookie, now, func(s *issuedSessionSpec) { s.command, s.proof.ID = command, auth.ProofID(command) })
		owner.signin = &passkey.SigninResult{Session: issued, CSRF: csrf}
		h, err := NewSigninVerifyHandler(c)
		if err != nil {
			t.Fatal(err)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, signinRequest("signin-verify", `{"mode":"discoverable","flowID":"AAAAAAAAAAAAAAAAAAAAAQ","commandID":"AAAAAAAAAAAAAAAAAAAAAg","ceremonyID":"AAAAAAAAAAAAAAAAAAAAAw","response":{}}`, flow, device))
		if w.Code != http.StatusOK || owner.completions != 1 || w.Header().Get("Set-Cookie") == "" || !deliveredSignin(w.Body.Bytes(), command, false) {
			t.Fatal("a committed discoverable signin was not delivered", w.Code, w.Body.String())
		}
	})
	t.Run("signup", func(t *testing.T) {
		c, denied, flow, device := signupFixture(t)
		now := c.Now()
		c.Now = func() time.Time { return now }
		denied.source = passkey.CeremonyRateSource{CeremonyID: "AAAAAAAAAAAAAAAAAAAAAw", Kind: passkey.RateSourceAnonymousFlow, AnonymousFlowID: "AAAAAAAAAAAAAAAAAAAAAQ", Lifetime: 5 * time.Minute}
		issued, csrf := passkeyIssue(t, c.SessionCookie, now, func(s *issuedSessionSpec) { s.command, s.proof.ID = command, auth.ProofID(command) })
		owner := &scriptedSignup{deniedSignup: *denied, signup: &passkey.SignupResult{Session: issued, CSRF: csrf}}
		c.Service = owner
		h, err := newSignupHandler(c, nil, true)
		if err != nil {
			t.Fatal(err)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, signupRequest("register-verify", `{"mode":"signup","flowID":"AAAAAAAAAAAAAAAAAAAAAQ","commandID":"AAAAAAAAAAAAAAAAAAAAAg","ceremonyID":"AAAAAAAAAAAAAAAAAAAAAw","response":{}}`, flow, device))
		if w.Code != http.StatusOK || owner.completions != 1 || w.Header().Get("Set-Cookie") == "" || !deliveredSignin(w.Body.Bytes(), command, true) {
			t.Fatal("a committed signup was not delivered", w.Code, w.Body.String())
		}
	})
}

// deliveredSignin reports whether a body is the committed session delivery
// of command, marked registered exactly for signup.
func deliveredSignin(body []byte, command identity.CommandID, signup bool) bool {
	var out struct {
		SignedIn      bool               `json:"signedIn"`
		CommandID     identity.CommandID `json:"commandID"`
		CommitOutcome string             `json:"commitOutcome"`
		SessionID     string             `json:"sessionID"`
		Registered    bool               `json:"registered"`
	}
	return json.Unmarshal(body, &out) == nil && out.SignedIn && out.CommandID == command && out.CommitOutcome == "committed" && out.SessionID == "session-a" && out.Registered == signup
}
