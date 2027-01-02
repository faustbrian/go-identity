package passkeyhttp

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/email"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/session"
	passkey "github.com/faustbrian/go-passkey"
)

// scriptedSignin answers the native signin calls a row chooses; nil keeps the
// denying default.
type scriptedSignin struct {
	deniedSignin
	options *passkey.KeyedAssertionOptionsResult
	source  *passkey.CeremonyRateSource
	signin  *passkey.SigninResult
}

func (s *scriptedSignin) DiscoverableSignin(ctx context.Context, r passkey.DiscoverableSigninCompletion) (passkey.SigninResult, error) {
	if s.signin == nil {
		return s.deniedSignin.DiscoverableSignin(ctx, r)
	}
	s.completions++
	return *s.signin, nil
}

func (s *scriptedSignin) Signin(ctx context.Context, r passkey.SigninCompletion) (passkey.SigninResult, error) {
	if s.signin == nil {
		return s.deniedSignin.Signin(ctx, r)
	}
	s.completions++
	return *s.signin, nil
}

func (s *scriptedSignin) KeyedAuthenticationOptions(ctx context.Context, r passkey.KeyedSigninOptionsRequest) (passkey.KeyedAssertionOptionsResult, error) {
	if s.options == nil {
		return s.deniedSignin.KeyedAuthenticationOptions(ctx, r)
	}
	s.deniedSignin.options++
	s.last = r
	return *s.options, nil
}

func (s *scriptedSignin) KeyedDiscoverableAuthenticationOptions(ctx context.Context, r passkey.KeyedDiscoverableOptionsRequest) (passkey.KeyedAssertionOptionsResult, error) {
	if s.options == nil {
		return s.deniedSignin.KeyedDiscoverableAuthenticationOptions(ctx, r)
	}
	s.deniedSignin.options++
	return *s.options, nil
}

func (s *scriptedSignin) SigninRateSource(ctx context.Context, r passkey.SigninCeremonyRateRequest) (passkey.CeremonyRateSource, error) {
	if s.source == nil {
		return s.deniedSignin.SigninRateSource(ctx, r)
	}
	s.sources++
	return *s.source, nil
}

func (s *scriptedSignin) DiscoverableSigninRateSource(ctx context.Context, r passkey.DiscoverableCeremonyRateRequest) (passkey.CeremonyRateSource, error) {
	if s.source == nil {
		return s.deniedSignin.DiscoverableSigninRateSource(ctx, r)
	}
	s.sources++
	return *s.source, nil
}

func scriptedSigninFixture(t *testing.T) (SigninConfig, *scriptedSignin, *http.Cookie, *http.Cookie) {
	t.Helper()
	c, denied, flow, device := signinFixture(t)
	owner := &scriptedSignin{deniedSignin: *denied}
	c.Service = owner
	return c, owner, flow, device
}

const (
	signinIdentifiedWire   = `{"mode":"identified","flowID":"AAAAAAAAAAAAAAAAAAAAAQ","identifier":"person@example.invalid"}`
	signinDiscoverableWire = `{"mode":"discoverable","flowID":"AAAAAAAAAAAAAAAAAAAAAQ"}`
)

func signinOptionsReceipt(t *testing.T) identity.CommandResult {
	t.Helper()
	op := identity.FeatureOperation{Owner: "passkey", OperationID: "identity.passkey.signin-options", SchemaID: "identity.passkey.signin-options.native-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired, SubjectRequirement: identity.FeatureSubjectAnonymousFlow}
	receipt := identity.CommandResult{Binding: identity.CommandBinding{CommandID: "AAAAAAAAAAAAAAAAAAAAAw", TenantID: "tenant-a", AnonymousFlowID: "AAAAAAAAAAAAAAAAAAAAAQ", ActorID: "service-a", ActorKind: authorization.SubjectServiceAccount, OperationID: op.OperationID, PolicyID: "policy-a", PolicyVersion: 9, SchemaID: op.SchemaID, SchemaVersion: 1, CorrelationID: "correlation-a", RecordID: "AAAAAAAAAAAAAAAAAAAAAw"}, Outcome: identity.CommitOutcomeCommitted, AuditEventID: "options-audit", Feature: &identity.FeatureReceipt{Operation: op, BeforeVersion: 0, AfterVersion: 1}}
	if err := receipt.Validate(); err != nil {
		t.Fatal("invalid receipt fixture", err)
	}
	return receipt
}

func TestSigninHandlersRefuseEveryInvalidConfiguration(t *testing.T) {
	base, _, _, _ := signinFixture(t)
	for _, complete := range []bool{false, true} {
		if _, err := newSigninHandler(base, nil, complete, nil); err != nil {
			t.Fatal("the fixture configuration was refused", complete, err)
		}
	}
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
	for name, mutate := range map[string]func(*SigninConfig){
		"no service":                       func(c *SigninConfig) { c.Service = nil },
		"no clock":                         func(c *SigninConfig) { c.Now = nil },
		"duration too short":               func(c *SigninConfig) { c.MaximumDuration = time.Millisecond - 1 },
		"duration too long":                func(c *SigninConfig) { c.MaximumDuration = 30*time.Second + 1 },
		"no audience":                      func(c *SigninConfig) { c.Audience = "" },
		"invalid network":                  func(c *SigninConfig) { c.Network = identityhttp.NetworkConfig{} },
		"invalid flow cookie":              func(c *SigninConfig) { c.FlowCookie = session.CookiePolicy{} },
		"other flow cookie name":           func(c *SigninConfig) { c.FlowCookie = otherFlow },
		"invalid session cookie":           func(c *SigninConfig) { c.SessionCookie = session.CookiePolicy{} },
		"flow cookie as session":           func(c *SigninConfig) { c.SessionCookie = flowAsSession },
		"device cookie as session":         func(c *SigninConfig) { c.SessionCookie = deviceAsSession },
		"invalid device codec":             func(c *SigninConfig) { c.Device = session.BrowserDeviceConfig{} },
		"discoverable only off":            func(c *SigninConfig) { c.DiscoverableOnly, c.Discoverable = true, false },
		"conditional without discoverable": func(c *SigninConfig) { c.Conditional, c.Discoverable = true, false },
		"conditional unsupported":          func(c *SigninConfig) { c.Conditional, c.Discoverable = true, true },
		"no address policy":                func(c *SigninConfig) { c.Address = email.AddressParser{} },
		"no actor":                         func(c *SigninConfig) { c.ActorID = "" },
	} {
		for _, complete := range []bool{false, true} {
			c := base
			mutate(&c)
			if h, err := newSigninHandler(c, nil, complete, nil); h != nil || err == nil {
				t.Fatal("an invalid signin configuration was accepted", name, complete)
			}
		}
	}
	options := base
	options.OptionsRate = nil
	if _, err := newSigninHandler(options, nil, false, nil); err == nil {
		t.Fatal("options accepted a missing options rate")
	}
	if _, err := newSigninHandler(options, nil, true, nil); err != nil {
		t.Fatal("verify required the options rate", err)
	}
	verify := base
	verify.VerificationRate = nil
	if _, err := newSigninHandler(verify, nil, true, nil); err == nil {
		t.Fatal("verify accepted a missing verification rate")
	}
	if _, err := newSigninHandler(verify, nil, false, nil); err != nil {
		t.Fatal("options required the verification rate", err)
	}
}

// Signin options reach native only with a selected mode, both cookies, a
// parseable flow token, open rate admission and a known device.
func TestSigninOptionsRefusesEveryForeignRequest(t *testing.T) {
	for name, tc := range map[string]struct {
		body      string
		config    func(*SigninConfig)
		closeRate bool
		request   func(*http.Request)
		status    int
	}{
		"discoverable not selected":         {body: signinDiscoverableWire, config: func(c *SigninConfig) { c.Discoverable = false }, status: 400},
		"identified when discoverable only": {body: signinIdentifiedWire, config: func(c *SigninConfig) { c.Discoverable, c.DiscoverableOnly = true, true }, status: 400},
		"no flow cookie": {body: signinIdentifiedWire, request: func(r *http.Request) {
			c, _ := r.Cookie("__Host-identity_device")
			r.Header.Set("Cookie", c.String())
		}, status: 400},
		"no device cookie": {body: signinIdentifiedWire, request: func(r *http.Request) {
			c, _ := r.Cookie("__Host-identity_flow")
			r.Header.Set("Cookie", c.String())
		}, status: 400},
		"malformed flow token": {body: signinIdentifiedWire, request: func(r *http.Request) {
			c, _ := r.Cookie("__Host-identity_device")
			r.Header.Set("Cookie", "__Host-identity_flow=short; "+c.String())
		}, status: 400},
		"closed options rate": {body: signinIdentifiedWire, closeRate: true, status: 503},
		"unknown device": {body: signinIdentifiedWire, request: func(r *http.Request) {
			c, _ := r.Cookie("__Host-identity_flow")
			r.Header.Set("Cookie", c.String()+"; __Host-identity_device="+strings.Repeat("A", 43))
		}, status: 403},
		"zero clock":         {body: signinIdentifiedWire, config: func(c *SigninConfig) { c.Now = func() time.Time { return time.Time{} } }, status: 503},
		"invalid identifier": {body: `{"mode":"identified","flowID":"AAAAAAAAAAAAAAAAAAAAAQ","identifier":"not-an-address"}`, status: 400},
		"lapsed before handle": {body: signinDiscoverableWire, config: func(c *SigninConfig) {
			c.Discoverable = true
			c.Now = steppedClock(c.Now(), 3)
		}, status: 503},
	} {
		t.Run(name, func(t *testing.T) {
			c, owner, flow, device := scriptedSigninFixture(t)
			if tc.config != nil {
				tc.config(&c)
			}
			h, err := NewSigninOptionsHandler(c)
			if err != nil {
				t.Fatal(err)
			}
			if tc.closeRate {
				if err := c.OptionsRate.Close(); err != nil {
					t.Fatal(err)
				}
			}
			r := signinRequest("signin-options", tc.body, flow, device)
			if tc.request != nil {
				tc.request(r)
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != tc.status || owner.deniedSignin.options != 0 {
				t.Fatal("a foreign signin request reached native options", w.Code, owner.deniedSignin.options, w.Body.String())
			}
		})
	}
}

// Options are delivered only for the configured service actor's committed
// original command on this tenant and flow.
func TestSigninOptionsDeliversOnlyTheOriginalReceipt(t *testing.T) {
	for name, tc := range map[string]struct {
		body   string
		mutate func(*passkey.KeyedAssertionOptionsResult)
		status int
	}{
		"replayed identified":   {signinIdentifiedWire, nil, 200},
		"replayed discoverable": {signinDiscoverableWire, nil, 200},
		"uncommitted":           {signinIdentifiedWire, func(o *passkey.KeyedAssertionOptionsResult) { o.Receipt.Outcome = identity.CommitOutcomeUnknown }, 503},
		"invalid receipt":       {signinIdentifiedWire, func(o *passkey.KeyedAssertionOptionsResult) { o.Receipt.Binding.CommandID = "" }, 503},
		"other command":         {signinIdentifiedWire, func(o *passkey.KeyedAssertionOptionsResult) { o.CommandID = "AAAAAAAAAAAAAAAAAAAABA" }, 503},
		"other tenant":          {signinIdentifiedWire, func(o *passkey.KeyedAssertionOptionsResult) { o.Receipt.Binding.TenantID = "tenant-b" }, 503},
		"other flow": {signinIdentifiedWire, func(o *passkey.KeyedAssertionOptionsResult) {
			o.Receipt.Binding.AnonymousFlowID = "AAAAAAAAAAAAAAAAAAAAAg"
		}, 503},
		"other actor": {signinIdentifiedWire, func(o *passkey.KeyedAssertionOptionsResult) { o.Receipt.Binding.ActorID = "service-b" }, 503},
		"user actor":  {signinIdentifiedWire, func(o *passkey.KeyedAssertionOptionsResult) { o.Receipt.Binding.ActorKind = authorization.SubjectUser }, 503},
		"other operation": {signinIdentifiedWire, func(o *passkey.KeyedAssertionOptionsResult) {
			o.Receipt.Binding.OperationID = "identity.passkey.signin-verify"
		}, 503},
		"fresh without ceremony": {signinIdentifiedWire, func(o *passkey.KeyedAssertionOptionsResult) { o.Replayed = false }, 503},
	} {
		t.Run(name, func(t *testing.T) {
			c, owner, flow, device := scriptedSigninFixture(t)
			c.Discoverable = true
			receipt := signinOptionsReceipt(t)
			out := passkey.KeyedAssertionOptionsResult{CommandID: receipt.Binding.CommandID, Receipt: receipt, Replayed: true}
			if tc.mutate != nil {
				tc.mutate(&out)
			}
			owner.options = &out
			h, err := NewSigninOptionsHandler(c)
			if err != nil {
				t.Fatal(err)
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, signinRequest("signin-options", tc.body, flow, device))
			if w.Code != tc.status || owner.deniedSignin.options != 1 {
				t.Fatal("signin options delivered the wrong outcome", w.Code, w.Body.String())
			}
			var response optionsResponse
			if tc.status == 200 && (json.Unmarshal(w.Body.Bytes(), &response) != nil || response.CommandID != receipt.Binding.CommandID || !response.Replayed || len(response.Options) != 0) {
				t.Fatal("the original replay was not delivered exactly", w.Body.String())
			}
		})
	}
}

// Verification reaches native signin only with the exact five-minute source
// for the selected mode: an identifier source for identified signin and an
// anonymous-flow source for discoverable signin, never a user source.
func TestSigninVerifyRefusesEveryForeignSource(t *testing.T) {
	const identified = `{"mode":"identified","flowID":"AAAAAAAAAAAAAAAAAAAAAQ","identifier":"person@example.invalid","commandID":"AAAAAAAAAAAAAAAAAAAAAg","ceremonyID":"AAAAAAAAAAAAAAAAAAAAAw","response":{}}`
	const discoverable = `{"mode":"discoverable","flowID":"AAAAAAAAAAAAAAAAAAAAAQ","commandID":"AAAAAAAAAAAAAAAAAAAAAg","ceremonyID":"AAAAAAAAAAAAAAAAAAAAAw","response":{}}`
	byIdentifier := passkey.CeremonyRateSource{CeremonyID: "AAAAAAAAAAAAAAAAAAAAAw", Kind: passkey.RateSourceIdentifier, Identifier: "person@example.invalid", Lifetime: 5 * time.Minute}
	byFlow := passkey.CeremonyRateSource{CeremonyID: "AAAAAAAAAAAAAAAAAAAAAw", Kind: passkey.RateSourceAnonymousFlow, AnonymousFlowID: "AAAAAAAAAAAAAAAAAAAAAQ", Lifetime: 5 * time.Minute}
	// Positive controls: each unmutated source reaches native completion once,
	// so every refusal row below fails only for its own mutated field.
	for name, tc := range map[string]struct {
		body   string
		source passkey.CeremonyRateSource
	}{"identified control": {identified, byIdentifier}, "discoverable control": {discoverable, byFlow}} {
		t.Run(name, func(t *testing.T) {
			c, owner, flow, device := scriptedSigninFixture(t)
			c.Discoverable = true
			source := tc.source
			owner.source = &source
			h, err := NewSigninVerifyHandler(c)
			if err != nil {
				t.Fatal(err)
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, signinRequest("signin-verify", tc.body, flow, device))
			if w.Code != http.StatusForbidden || owner.sources != 1 || owner.completions != 1 {
				t.Fatal("an exact signin source did not reach native completion", w.Code, owner.completions, w.Body.String())
			}
		})
	}
	for name, tc := range map[string]struct {
		body   string
		source passkey.CeremonyRateSource
		mutate func(*passkey.CeremonyRateSource)
	}{
		"other ceremony":             {identified, byIdentifier, func(s *passkey.CeremonyRateSource) { s.CeremonyID = "AAAAAAAAAAAAAAAAAAAABA" }},
		"other lifetime":             {identified, byIdentifier, func(s *passkey.CeremonyRateSource) { s.Lifetime = time.Minute }},
		"user source":                {identified, byIdentifier, func(s *passkey.CeremonyRateSource) { s.UserID = "user-a" }},
		"identified by flow":         {identified, byFlow, nil},
		"other identifier":           {identified, byIdentifier, func(s *passkey.CeremonyRateSource) { s.Identifier = "other@example.invalid" }},
		"identifier with flow":       {identified, byIdentifier, func(s *passkey.CeremonyRateSource) { s.AnonymousFlowID = "AAAAAAAAAAAAAAAAAAAAAQ" }},
		"discoverable by identifier": {discoverable, byIdentifier, nil},
		"other flow":                 {discoverable, byFlow, func(s *passkey.CeremonyRateSource) { s.AnonymousFlowID = "AAAAAAAAAAAAAAAAAAAAAg" }},
		"flow with identifier":       {discoverable, byFlow, func(s *passkey.CeremonyRateSource) { s.Identifier = "person@example.invalid" }},
	} {
		t.Run(name, func(t *testing.T) {
			c, owner, flow, device := scriptedSigninFixture(t)
			c.Discoverable = true
			source := tc.source
			if tc.mutate != nil {
				tc.mutate(&source)
			}
			owner.source = &source
			h, err := NewSigninVerifyHandler(c)
			if err != nil {
				t.Fatal(err)
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, signinRequest("signin-verify", tc.body, flow, device))
			if w.Code != http.StatusServiceUnavailable || owner.sources != 1 || owner.completions != 0 {
				t.Fatal("a foreign signin source reached native signin", w.Code, owner.completions, w.Body.String())
			}
		})
	}
}
