package passkeyhttp

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/session"
	passkey "github.com/faustbrian/go-passkey"
	webauthn "github.com/faustbrian/go-webauthn"
)

// protocolRegistration generates genuine registration options through the
// public WebAuthn owner for the given ceremony context, on its tenant and the
// fixture origin.
func protocolRegistration(t *testing.T, now time.Time, ceremony webauthn.CeremonyContext, residentKey bool) webauthn.RegistrationOptions {
	t.Helper()
	return protocolRegistrationFor(t, now, ceremony, residentKey, "https://tenant.example")
}

// protocolRegistrationFor generates genuine registration options for the
// ceremony context's tenant and the given relying-party origin.
func protocolRegistrationFor(t *testing.T, now time.Time, ceremony webauthn.CeremonyContext, residentKey bool, origin string) webauthn.RegistrationOptions {
	t.Helper()
	key, err := webauthn.NewChallengeDigestKey(bytes.Repeat([]byte{4}, 32))
	if err != nil {
		t.Fatal(err)
	}
	protocol, err := webauthn.New(webauthn.Config{TenantID: ceremony.TenantID, RelyingParty: webauthn.RelyingParty{ID: "tenant.example", Name: "Example", Origins: []string{origin}, Version: 1}, ChallengeKey: key, MaximumDuration: time.Second}, webauthn.Dependencies{Store: deletionOptionsStore{now: now}})
	if err != nil {
		t.Fatal(err)
	}
	options, err := protocol.BeginRegistration(t.Context(), webauthn.BeginRegistrationRequest{Context: ceremony, UserHandle: bytes.Repeat([]byte{5}, 32), Origin: origin, ResidentKeyRequired: residentKey})
	if err != nil {
		t.Fatal(err)
	}
	return options
}

// scriptedSignup answers the signup options and source calls a row chooses.
type scriptedSignup struct {
	deniedSignup
	options   *passkey.KeyedRegistrationOptionsResult
	err       error
	sourceErr error
	signup    *passkey.SignupResult
}

func (s *scriptedSignup) Signup(ctx context.Context, r passkey.SignupCompletion) (passkey.SignupResult, error) {
	if s.signup == nil {
		return s.deniedSignup.Signup(ctx, r)
	}
	s.completions++
	return *s.signup, nil
}

func (s *scriptedSignup) SignupRateSource(ctx context.Context, r passkey.SignupCeremonyRateRequest) (passkey.CeremonyRateSource, error) {
	if s.sourceErr != nil {
		s.sources++
		return passkey.CeremonyRateSource{}, s.sourceErr
	}
	return s.deniedSignup.SignupRateSource(ctx, r)
}

func (s *scriptedSignup) KeyedSignupOptions(ctx context.Context, r passkey.KeyedSignupOptionsRequest) (passkey.KeyedRegistrationOptionsResult, error) {
	if s.options == nil && s.err == nil {
		return s.deniedSignup.KeyedSignupOptions(ctx, r)
	}
	s.deniedSignup.options++
	if s.options == nil {
		return passkey.KeyedRegistrationOptionsResult{}, s.err
	}
	return *s.options, s.err
}

const signupOptionsWire = `{"mode":"signup","flowID":"AAAAAAAAAAAAAAAAAAAAAQ"}`

func signupOptionsReceipt(t *testing.T, id identity.CommandID) identity.CommandResult {
	t.Helper()
	receipt := signinOptionsReceipt(t)
	receipt.Binding.CommandID, receipt.Binding.RecordID = id, string(id)
	receipt.Binding.OperationID = "identity.passkey.register-options"
	receipt.Binding.SchemaID = "identity.passkey.register-options.signup-v1"
	receipt.Feature.Operation.OperationID, receipt.Feature.Operation.SchemaID = receipt.Binding.OperationID, receipt.Binding.SchemaID
	if err := receipt.Validate(); err != nil {
		t.Fatal("invalid receipt fixture", err)
	}
	return receipt
}

func TestSignupHandlersRefuseEveryInvalidConfiguration(t *testing.T) {
	base, _, _, _ := signupFixture(t)
	flowAsSession, err := session.NewCookiePolicy(session.CookieConfig{Name: "__Host-identity_flow", SameSite: http.SameSiteLaxMode})
	if err != nil {
		t.Fatal(err)
	}
	deviceAsSession, err := session.NewCookiePolicy(session.CookieConfig{Name: "__Host-identity_device", SameSite: http.SameSiteLaxMode})
	if err != nil {
		t.Fatal(err)
	}
	otherFlow, err := session.NewCookiePolicy(session.CookieConfig{Name: "__Host-other_flow", SameSite: http.SameSiteLaxMode})
	if err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(*SignupConfig){
		"no service":               func(c *SignupConfig) { c.Service = nil },
		"no clock":                 func(c *SignupConfig) { c.Now = nil },
		"duration too short":       func(c *SignupConfig) { c.MaximumDuration = time.Millisecond - 1 },
		"duration too long":        func(c *SignupConfig) { c.MaximumDuration = 30*time.Second + 1 },
		"no audience":              func(c *SignupConfig) { c.Audience = "" },
		"invalid network":          func(c *SignupConfig) { c.Network = identityhttp.NetworkConfig{} },
		"invalid flow cookie":      func(c *SignupConfig) { c.FlowCookie = session.CookiePolicy{} },
		"other flow cookie name":   func(c *SignupConfig) { c.FlowCookie = otherFlow },
		"invalid session cookie":   func(c *SignupConfig) { c.SessionCookie = session.CookiePolicy{} },
		"flow cookie as session":   func(c *SignupConfig) { c.SessionCookie = flowAsSession },
		"device cookie as session": func(c *SignupConfig) { c.SessionCookie = deviceAsSession },
		"invalid device codec":     func(c *SignupConfig) { c.Device = session.BrowserDeviceConfig{} },
		"no actor":                 func(c *SignupConfig) { c.ActorID = "" },
	} {
		for _, complete := range []bool{false, true} {
			c := base
			mutate(&c)
			if h, err := newSignupHandler(c, nil, complete); h != nil || err == nil {
				t.Fatal("an invalid signup configuration was accepted", name, complete)
			}
		}
	}
	options := base
	options.OptionsRate = nil
	if _, err := newSignupHandler(options, nil, false); err == nil {
		t.Fatal("options accepted a missing options rate")
	}
	if _, err := newSignupHandler(options, nil, true); err != nil {
		t.Fatal("verify required the options rate", err)
	}
	verify := base
	verify.VerificationRate = nil
	if _, err := newSignupHandler(verify, nil, true); err == nil {
		t.Fatal("verify accepted a missing verification rate")
	}
	if _, err := newSignupHandler(verify, nil, false); err != nil {
		t.Fatal("options required the verification rate", err)
	}
}

// Signup options reach native only with the signup mode, no ambient
// session, both flow and device cookies, a parseable flow token, open rate
// admission, a known device and freshness through delivery.
func TestSignupOptionsRefusesEveryForeignRequest(t *testing.T) {
	for name, tc := range map[string]struct {
		body      string
		config    func(*SignupConfig)
		closeRate bool
		request   func(*http.Request)
		status    int
	}{
		"not signup mode": {body: `{"proofID":"AAAAAAAAAAAAAAAAAAAAAQ"}`, status: 400},
		"ambient session": {request: func(r *http.Request) { r.Header.Add("Cookie", "__Host-identity_session="+strings.Repeat("A", 43)) }, status: 400},
		"no device cookie": {request: func(r *http.Request) {
			c, _ := r.Cookie("__Host-identity_flow")
			r.Header.Set("Cookie", c.String())
		}, status: 400},
		"malformed flow token": {request: func(r *http.Request) {
			c, _ := r.Cookie("__Host-identity_device")
			r.Header.Set("Cookie", "__Host-identity_flow=short; "+c.String())
		}, status: 400},
		"zero clock":  {config: func(c *SignupConfig) { c.Now = func() time.Time { return time.Time{} } }, status: 503},
		"closed rate": {closeRate: true, status: 503},
		"unknown device": {request: func(r *http.Request) {
			c, _ := r.Cookie("__Host-identity_flow")
			r.Header.Set("Cookie", c.String()+"; __Host-identity_device="+strings.Repeat("A", 43))
		}, status: 403},
		"lapsed before handle": {config: func(c *SignupConfig) { c.Now = steppedClock(c.Now(), 3) }, status: 503},
	} {
		t.Run(name, func(t *testing.T) {
			c, denied, flow, device := signupFixture(t)
			owner := &scriptedSignup{deniedSignup: *denied}
			c.Service = owner
			if tc.config != nil {
				tc.config(&c)
			}
			h, err := newSignupHandler(c, nil, false)
			if err != nil {
				t.Fatal(err)
			}
			if tc.closeRate {
				if err := c.OptionsRate.Close(); err != nil {
					t.Fatal(err)
				}
			}
			body := signupOptionsWire
			if tc.body != "" {
				body = tc.body
			}
			r := signupRequest("register-options", body, flow, device)
			if tc.request != nil {
				tc.request(r)
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != tc.status || owner.deniedSignup.options != 0 {
				t.Fatal("a foreign signup request reached native options", w.Code, w.Body.String())
			}
		})
	}
}

// Signup options are delivered only for the service actor's committed
// original command, and a fresh result only with a genuine resident-key
// creation ceremony for a new user of this tenant.
func TestSignupOptionsDeliversOnlyTheOriginalCeremony(t *testing.T) {
	const id = identity.CommandID("AAAAAAAAAAAAAAAAAAAABA")
	genuine := webauthn.CeremonyContext{CommandID: id, TenantID: "tenant-a", UserID: "new-user", ActorID: "service-a", CorrelationID: "original"}
	for name, tc := range map[string]struct {
		replayed    bool
		receipt     func(*identity.CommandResult)
		context     *webauthn.CeremonyContext
		residentKey bool
		origin      string
		status      int
	}{
		"replayed original":      {replayed: true, status: 200},
		"fresh original":         {context: &genuine, residentKey: true, status: 200},
		"uncommitted":            {replayed: true, receipt: func(r *identity.CommandResult) { r.Outcome = identity.CommitOutcomeUnknown }, status: 503},
		"other tenant":           {replayed: true, receipt: func(r *identity.CommandResult) { r.Binding.TenantID = "tenant-b" }, status: 503},
		"other flow":             {replayed: true, receipt: func(r *identity.CommandResult) { r.Binding.AnonymousFlowID = "AAAAAAAAAAAAAAAAAAAAAg" }, status: 503},
		"other actor":            {replayed: true, receipt: func(r *identity.CommandResult) { r.Binding.ActorID = "service-b" }, status: 503},
		"user actor":             {replayed: true, receipt: func(r *identity.CommandResult) { r.Binding.ActorKind = authorization.SubjectUser }, status: 503},
		"other operation":        {replayed: true, receipt: func(r *identity.CommandResult) { r.Binding.OperationID = "identity.passkey.register-verify" }, status: 503},
		"fresh without ceremony": {status: 503},
		"no resident key":        {context: &genuine, status: 503},
		"other ceremony actor":   {context: &webauthn.CeremonyContext{CommandID: id, TenantID: "tenant-a", UserID: "new-user", ActorID: "service-b", CorrelationID: "original"}, residentKey: true, status: 503},
		"other command":          {context: &webauthn.CeremonyContext{CommandID: "AAAAAAAAAAAAAAAAAAAABQ", TenantID: "tenant-a", UserID: "new-user", ActorID: "service-a", CorrelationID: "original"}, residentKey: true, status: 503},
		"ceremony other tenant":  {context: &webauthn.CeremonyContext{CommandID: id, TenantID: "tenant-b", UserID: "new-user", ActorID: "service-a", CorrelationID: "original"}, residentKey: true, status: 503},
		"ceremony other origin":  {context: &genuine, residentKey: true, origin: "https://login.tenant.example", status: 503},
	} {
		t.Run(name, func(t *testing.T) {
			c, denied, flow, device := signupFixture(t)
			now := c.Now()
			c.Now = func() time.Time { return now }
			owner := &scriptedSignup{deniedSignup: *denied}
			c.Service = owner
			receipt := signupOptionsReceipt(t, id)
			if tc.receipt != nil {
				tc.receipt(&receipt)
			}
			result := passkey.KeyedRegistrationOptionsResult{CommandID: id, Receipt: receipt, Replayed: tc.replayed}
			if tc.context != nil {
				origin := "https://tenant.example"
				if tc.origin != "" {
					origin = tc.origin
				}
				result.Options = protocolRegistrationFor(t, now, *tc.context, tc.residentKey, origin)
			}
			owner.options = &result
			h, err := newSignupHandler(c, nil, false)
			if err != nil {
				t.Fatal(err)
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, signupRequest("register-options", signupOptionsWire, flow, device))
			var out optionsResponse
			if w.Code != tc.status || owner.deniedSignup.options != 1 {
				t.Fatal("signup options delivered the wrong outcome", w.Code, w.Body.String())
			}
			if tc.status == 200 && (json.Unmarshal(w.Body.Bytes(), &out) != nil || out.CommandID != id || out.Replayed != tc.replayed || (len(out.Options) == 0) == (tc.context != nil)) {
				t.Fatal("the original options were not delivered exactly", w.Body.String())
			}
		})
	}
}

// Signup completion reaches native signup only with this flow's exact
// anonymous five-minute ceremony source.
func TestSignupVerifyRefusesEveryForeignSource(t *testing.T) {
	const body = `{"mode":"signup","flowID":"AAAAAAAAAAAAAAAAAAAAAQ","commandID":"AAAAAAAAAAAAAAAAAAAAAg","ceremonyID":"AAAAAAAAAAAAAAAAAAAAAw","response":{}}`
	original := passkey.CeremonyRateSource{CeremonyID: "AAAAAAAAAAAAAAAAAAAAAw", Kind: passkey.RateSourceAnonymousFlow, AnonymousFlowID: "AAAAAAAAAAAAAAAAAAAAAQ", Lifetime: 5 * time.Minute}
	t.Run("native source denial", func(t *testing.T) {
		c, denied, flow, device := signupFixture(t)
		owner := &scriptedSignup{deniedSignup: *denied, sourceErr: identity.ForbiddenError{}}
		c.Service = owner
		h, err := newSignupHandler(c, nil, true)
		if err != nil {
			t.Fatal(err)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, signupRequest("register-verify", body, flow, device))
		if w.Code != http.StatusForbidden || owner.sources != 1 || owner.completions != 0 {
			t.Fatal("a native source denial reached native signup", w.Code, w.Body.String())
		}
	})
	for name, mutate := range map[string]func(*passkey.CeremonyRateSource){
		"user kind":      func(s *passkey.CeremonyRateSource) { s.Kind = passkey.RateSourceUser },
		"other flow":     func(s *passkey.CeremonyRateSource) { s.AnonymousFlowID = "AAAAAAAAAAAAAAAAAAAAAg" },
		"other ceremony": func(s *passkey.CeremonyRateSource) { s.CeremonyID = "AAAAAAAAAAAAAAAAAAAABA" },
		"other lifetime": func(s *passkey.CeremonyRateSource) { s.Lifetime = time.Minute },
		"user":           func(s *passkey.CeremonyRateSource) { s.UserID = "user-a" },
		"identifier":     func(s *passkey.CeremonyRateSource) { s.Identifier = "person@example.invalid" },
	} {
		t.Run(name, func(t *testing.T) {
			c, owner, flow, device := signupFixture(t)
			owner.source = original
			mutate(&owner.source)
			h, err := newSignupHandler(c, nil, true)
			if err != nil {
				t.Fatal(err)
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, signupRequest("register-verify", body, flow, device))
			if w.Code != http.StatusServiceUnavailable || owner.sources != 1 || owner.completions != 0 {
				t.Fatal("a foreign signup source reached native signup", w.Code, owner.completions, w.Body.String())
			}
		})
	}
}
