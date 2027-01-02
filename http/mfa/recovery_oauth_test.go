package mfahttp

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/mfa"
	"github.com/faustbrian/go-identity/session"
)

func oauthRecoveryFixture(t *testing.T) (RecoveryUseConfig, *recoveryNative, string, *http.Cookie) {
	t.Helper()
	base, totp, body, device := handlerFixture(t)
	owner := &recoveryNative{rate: totp.rate}
	var values map[string]any
	if err := json.Unmarshal([]byte(body), &values); err != nil || values == nil {
		t.Fatal("recovery fixture body malformed", err)
	}
	values["continuationID"] = values["challengeID"]
	for _, field := range []string{"challengeID", "factorID", "trustDevice", "code"} {
		delete(values, field)
	}
	values["recoveryCode"] = "synthetic-recovery-code"
	encoded, _ := json.Marshal(values)
	return RecoveryUseConfig{Network: base.Network, Service: owner, Rate: base.Rate, Origin: base.Origin, CallbackURL: base.CallbackURL, SessionCookie: base.SessionCookie, Device: base.Device, ActorID: base.ActorID, PolicyRevision: base.PolicyRevision, Audience: base.Audience, Now: base.Now, MaximumDuration: base.MaximumDuration}, owner, string(encoded), device
}

func recoveryRequest(t *testing.T, c RecoveryUseConfig, body string, device *http.Cookie, variants ...string) *http.Request {
	t.Helper()
	r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "https://tenant.example/v1/mfa/recovery-use", strings.NewReader(body))
	r.RequestURI, r.RemoteAddr = r.URL.RequestURI(), "127.0.0.1:4242"
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Origin", string(c.Origin))
	r.AddCookie(&http.Cookie{Name: "__Host-identity_flow", Value: strings.Repeat("A", 43)})
	r.AddCookie(device)
	for _, v := range variants {
		r.Header.Add("X-MFA-Variant", v)
	}
	return r
}

// The real OAuth recovery arm, reached through the feature's route, owns the
// singleton X-MFA-Variant: oauth value; beside the original-primary arm an
// absent header still reaches that arm, and other values reach neither.
func TestOAuthRecoveryArmReachesNativeOnlyUnderTheOAuthVariant(t *testing.T) {
	route := func(t *testing.T, features FeatureConfig) http.Handler {
		t.Helper()
		feature, err := NewFeature(features)
		if err != nil {
			t.Fatal(err)
		}
		ops, err := identityhttp.NewOperationDescriptors(identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
		if err != nil {
			t.Fatal(err)
		}
		for _, op := range ops {
			if op.Record.OperationID == "identity.mfa.recovery-use" {
				return op.Handler
			}
		}
		t.Fatal("recovery route missing")
		return nil
	}
	for _, row := range []struct {
		name         string
		variant      []string
		oauth, login bool
	}{
		{"oauth", []string{"oauth"}, true, false},
		{"absent", nil, false, true},
		{"other", []string{"password"}, false, false},
		{"duplicate", []string{"oauth", "oauth"}, false, false},
		{"case", []string{"OAuth"}, false, false},
	} {
		t.Run(row.name, func(t *testing.T) {
			oauthConfig, oauthOwner, body, device := oauthRecoveryFixture(t)
			loginConfig, loginOwner, loginBody, loginDevice := oauthRecoveryFixture(t)
			h := route(t, FeatureConfig{RecoveryUse: &loginConfig, OAuthRecoveryUse: &oauthConfig})
			// Each request carries the browser of the arm it targets, so only
			// the dispatch decides which owner it reaches.
			r := recoveryRequest(t, oauthConfig, body, device, row.variant...)
			if row.login {
				r = recoveryRequest(t, loginConfig, loginBody, loginDevice, row.variant...)
			}
			h.ServeHTTP(httptest.NewRecorder(), r)
			if (oauthOwner.calls > 0) != row.oauth {
				t.Fatal("OAuth recovery native reach", row.variant, oauthOwner.calls)
			}
			// Beside the OAuth arm the original arm still answers an absent
			// header, and only that header.
			if (loginOwner.calls > 0) != row.login {
				t.Fatal("original-primary recovery arm reach", row.variant, loginOwner.calls)
			}
		})
	}
	c, owner, body, device := oauthRecoveryFixture(t)
	h := route(t, FeatureConfig{OAuthRecoveryUse: &c})
	h.ServeHTTP(httptest.NewRecorder(), recoveryRequest(t, c, body, device))
	if owner.calls != 0 {
		t.Fatal("the OAuth recovery arm answered an absent variant")
	}
}

// The OAuth recovery arm delivers only an OAuth-primary recovery-code
// session, and neither original-primary arm, password or the magic-link
// default, ever delivers one or another primary's session.
func TestRecoveryDeliveryNeverSubstitutesOAuthPrimary(t *testing.T) {
	for _, selected := range []string{"password", "magic", "oauth"} {
		for _, returned := range []string{"password", "magic", "oauth"} {
			t.Run(selected+"/"+returned, func(t *testing.T) {
				c, owner, body, device := oauthRecoveryFixture(t)
				c.PasswordPrimary = selected == "password"
				owner.result = func(r mfa.RecoveryUseRequest) (mfa.RecoveryUseResult, error) {
					base := TOTPVerifyConfig{PasswordPrimary: returned == "password", OAuthPrimary: returned == "oauth", Now: c.Now, Audience: c.Audience, SessionCookie: c.SessionCookie}
					issued := issuance(t, base, mfa.TotpVerifyRequest{TenantID: r.TenantID, CommandID: r.CommandID, ChallengeID: mfa.ChallengeID(r.ContinuationID), FactorID: "BAQEBAQEBAQEBAQEBAQEBA"})
					factor, _ := issued.Session.Session.MFAAuthentication().Bindings()
					factor.Method, factor.RecoverySetID, factor.RecoverySetVersion = "recovery-code", "BQUFBQUFBQUFBQUFBQUFBQ", 1
					metadata, err := session.NewMFAAuthentication(factor)
					if err != nil {
						t.Fatal(err)
					}
					spec, _ := issued.Session.Session.Bindings()
					var record session.Session
					switch returned {
					case "password":
						record, err = session.NewSessionWithPasswordMFAAndCSRF(spec, metadata, issued.Session.Session.CSRFState())
					case "magic":
						record, err = session.NewSessionWithMagicLinkMFAAndCSRF(spec, issued.Session.Session.MagicLinkAuthentication(), metadata, issued.Session.Session.CSRFState())
					default:
						record, err = session.NewSessionWithOAuthMFAAndCSRF(spec, metadata, issued.Session.Session.CSRFState())
					}
					if err != nil {
						t.Fatal(err)
					}
					issued.Session.Session = record
					return mfa.RecoveryUseResult{Outcome: issued.Outcome, Session: issued.Session, CSRFToken: issued.CSRFToken, RecoveryRequired: true}, nil
				}
				h, err := newRecoveryUseHandler(c, selected == "oauth", nil)
				if err != nil {
					t.Fatal(err)
				}
				var variants []string
				if selected == "oauth" {
					variants = []string{"oauth"}
				}
				w := httptest.NewRecorder()
				h.ServeHTTP(w, recoveryRequest(t, c, body, device, variants...))
				if selected == returned {
					if w.Code != 200 || w.Header().Get("Set-Cookie") == "" {
						t.Fatal("matching recovery provenance lost delivery", w.Code, w.Body.String())
					}
				} else if w.Code == 200 || w.Header().Get("Set-Cookie") != "" {
					t.Fatal("recovery completion substituted another primary's session", w.Code)
				}
			})
		}
	}
	c, _, _, _ := oauthRecoveryFixture(t)
	c.PasswordPrimary = true
	if _, err := newRecoveryUseHandler(c, true, nil); err == nil {
		t.Fatal("an OAuth recovery arm selected password provenance too")
	}
}

// The recovery route documents the OAuth arm: "oauth" in the X-MFA-Variant
// enum, required only without the original-primary arm, and a valid router.
func TestOAuthRecoveryRouteDocumentsTheVariant(t *testing.T) {
	for name, beside := range map[string]bool{"oauth only": false, "beside the original arm": true} {
		oauth, _, _, _ := oauthRecoveryFixture(t)
		features := FeatureConfig{OAuthRecoveryUse: &oauth}
		if beside {
			login, _, _, _ := oauthRecoveryFixture(t)
			features.RecoveryUse = &login
		}
		feature, err := NewFeature(features)
		if err != nil {
			t.Fatal(err)
		}
		ops, err := identityhttp.NewOperationDescriptors(identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
		if err != nil {
			t.Fatal(err)
		}
		found := false
		for _, op := range ops {
			if op.Record.OperationID != "identity.mfa.recovery-use" {
				continue
			}
			var definition map[string]any
			if json.Unmarshal(op.Wire.Definition, &definition) != nil || definition == nil {
				t.Fatal("recovery wire malformed", name)
			}
			for _, value := range definition["parameters"].([]any) {
				p := value.(map[string]any)
				if p["name"] != "X-MFA-Variant" {
					continue
				}
				enum, _ := p["schema"].(map[string]any)["enum"].([]any)
				found = len(enum) == 1 && enum[0] == "oauth" && p["required"] == !beside
			}
		}
		if !found {
			t.Fatal("recovery route does not document the OAuth variant", name)
		}
		if _, _, err := identityhttp.NewRouter(identityhttp.TransportPolicy{Network: oauth.Network, HandlerTimeout: 1e9, Document: identityhttp.DocumentConfig{Title: "OAuth recovery", Version: "1"}}, ops, nil); err != nil {
			t.Fatal("OAuth recovery wire or router invalid", name, err)
		}
	}
}

// Router-level identity/mfa operation middleware binds to every arm of the
// OAuth OTP and recovery dispatch routes, as it does to a single completion
// handler, and runs on the OAuth arm's request.
func TestOAuthDispatchRoutesBindRouterMiddleware(t *testing.T) {
	hooks := 0
	middleware := []identityhttp.MiddlewareDescriptor{{Owner: "identity/mfa", Middleware: identityhttp.Middleware{Name: "oauth-dispatch-hook", Phase: identityhttp.MiddlewareBeforeHandler, Order: 1, Handler: func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hooks++
			next.ServeHTTP(w, r)
		})
	}}}}
	oauth, owner, body, device := oauthRecoveryFixture(t)
	login, _, _, _ := oauthRecoveryFixture(t)
	send, _, _, _ := otpSendFixture(t)
	verify, _, _, _, _ := otpHandlerFixture(t)
	feature, err := NewFeature(FeatureConfig{RecoveryUse: &login, OAuthRecoveryUse: &oauth, OAuthOTPSend: &send, OAuthOTPVerify: &verify})
	if err != nil {
		t.Fatal(err)
	}
	ops, err := identityhttp.NewOperationDescriptors(identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
	if err != nil {
		t.Fatal(err)
	}
	router, _, err := identityhttp.NewRouter(identityhttp.TransportPolicy{Network: oauth.Network, HandlerTimeout: 1e9, Document: identityhttp.DocumentConfig{Title: "OAuth dispatch middleware", Version: "1"}}, ops, middleware)
	if err != nil {
		t.Fatal("router refused identity/mfa middleware on the OAuth dispatch routes", err)
	}
	router.ServeHTTP(httptest.NewRecorder(), recoveryRequest(t, oauth, body, device, "oauth"))
	if hooks == 0 || owner.calls == 0 {
		t.Fatal("router middleware did not run on the OAuth recovery arm", hooks, owner.calls)
	}
}

// After a redirect or form-post OAuth signin the bearer arrives in the
// handoff cookie: the OAuth arm completes with the body token omitted and
// clears the cookie with the sign-in; a body token beside the cookie, or the
// cookie on a non-OAuth arm, is refused before the native owner.
func TestOAuthRecoveryArmTakesTheHandoffCookieBearer(t *testing.T) {
	handoff := func(t *testing.T, c RecoveryUseConfig, body string, keepToken bool) (string, *http.Cookie) {
		t.Helper()
		var values map[string]any
		if err := json.Unmarshal([]byte(body), &values); err != nil {
			t.Fatal(err)
		}
		token, _ := values["token"].(string)
		if !keepToken {
			delete(values, "token")
		}
		encoded, _ := json.Marshal(values)
		return string(encoded), &http.Cookie{Name: oauthMFAHandoffCookie, Value: token}
	}
	c, owner, body, device := oauthRecoveryFixture(t)
	owner.result = func(r mfa.RecoveryUseRequest) (mfa.RecoveryUseResult, error) {
		issued := issuance(t, TOTPVerifyConfig{OAuthPrimary: true, Now: c.Now, Audience: c.Audience, SessionCookie: c.SessionCookie}, mfa.TotpVerifyRequest{TenantID: r.TenantID, CommandID: r.CommandID, ChallengeID: mfa.ChallengeID(r.ContinuationID), FactorID: "BAQEBAQEBAQEBAQEBAQEBA"})
		factor, _ := issued.Session.Session.MFAAuthentication().Bindings()
		factor.Method, factor.RecoverySetID, factor.RecoverySetVersion = "recovery-code", "BQUFBQUFBQUFBQUFBQUFBQ", 1
		metadata, err := session.NewMFAAuthentication(factor)
		if err != nil {
			t.Fatal(err)
		}
		spec, _ := issued.Session.Session.Bindings()
		record, err := session.NewSessionWithOAuthMFAAndCSRF(spec, metadata, issued.Session.Session.CSRFState())
		if err != nil {
			t.Fatal(err)
		}
		issued.Session.Session = record
		return mfa.RecoveryUseResult{Outcome: issued.Outcome, Session: issued.Session, CSRFToken: issued.CSRFToken}, nil
	}
	h, err := newRecoveryUseHandler(c, true, nil)
	if err != nil {
		t.Fatal(err)
	}
	cookieBody, cookie := handoff(t, c, body, false)
	r := recoveryRequest(t, c, cookieBody, device, "oauth")
	r.AddCookie(cookie)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	cleared := false
	for _, set := range w.Header().Values("Set-Cookie") {
		cleared = cleared || strings.HasPrefix(set, oauthMFAHandoffCookie+"=;") && strings.Contains(set, "Path=/v1/mfa") && strings.Contains(set, "Max-Age=0")
	}
	if w.Code != 200 || owner.calls != 1 || !cleared {
		t.Fatal("the handoff cookie bearer did not complete and clear", w.Code, owner.calls, w.Header().Values("Set-Cookie"))
	}
	clears := func(w *httptest.ResponseRecorder) bool {
		for _, set := range w.Header().Values("Set-Cookie") {
			if strings.HasPrefix(set, oauthMFAHandoffCookie+"=;") && strings.Contains(set, "Path=/v1/mfa") && strings.Contains(set, "Max-Age=0") {
				return true
			}
		}
		return false
	}
	// A replayed cookie after the sign-in spent the continuation gets no
	// session, and its refusal clears the cookie again.
	owner.result = func(mfa.RecoveryUseRequest) (mfa.RecoveryUseResult, error) {
		return mfa.RecoveryUseResult{}, identity.ForbiddenError{}
	}
	r = recoveryRequest(t, c, cookieBody, device, "oauth")
	r.AddCookie(cookie)
	w = httptest.NewRecorder()
	h.ServeHTTP(w, r)
	for _, set := range w.Header().Values("Set-Cookie") {
		if !strings.HasPrefix(set, oauthMFAHandoffCookie+"=;") {
			t.Fatal("a replayed handoff cookie got a session cookie", set)
		}
	}
	if w.Code == 200 || w.Header().Get("X-CSRF-Token") != "" || !clears(w) {
		t.Fatal("a replayed handoff cookie was answered or kept", w.Code)
	}
	// A body token and the cookie together are refused outright, with no
	// precedence, before the native owner, and the cookie is cleared.
	calls := owner.calls
	both, bothCookie := handoff(t, c, body, true)
	r = recoveryRequest(t, c, both, device, "oauth")
	r.AddCookie(bothCookie)
	w = httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 400 || owner.calls != calls || !clears(w) {
		t.Fatal("a body token beside the handoff cookie was accepted or kept", w.Code)
	}
	// A foreign Origin is refused like the body path, and still clears.
	r = recoveryRequest(t, c, cookieBody, device, "oauth")
	r.Header.Set("Origin", "https://evil.example")
	r.AddCookie(cookie)
	w = httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code == 200 || owner.calls != calls || !clears(w) {
		t.Fatal("a cross-site handoff-cookie request reached the owner or kept the cookie", w.Code)
	}
	password, _, passwordBody, passwordDevice := oauthRecoveryFixture(t)
	password.PasswordPrimary = true
	ph, err := newRecoveryUseHandler(password, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	omitted, passwordCookie := handoff(t, password, passwordBody, false)
	r = recoveryRequest(t, password, omitted, passwordDevice)
	r.AddCookie(passwordCookie)
	w = httptest.NewRecorder()
	ph.ServeHTTP(w, r)
	if w.Code != 400 || clears(w) {
		t.Fatal("a non-OAuth arm took or cleared the handoff cookie", w.Code)
	}
}
