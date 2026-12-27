package mfahttp

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/mfa"
	"github.com/faustbrian/go-identity/session"
)

// A selected logout synchronizer cookie accompanies only a fresh committed
// password/TOTP completion and carries exactly its X-CSRF-Token; every other
// outcome delivers neither cookie. Without the policy nothing changes.
func TestTOTPHTTPLogoutCSRFCookieOnlyWithFreshCommit(t *testing.T) {
	synchronizer, err := session.NewCSRFCookiePolicy(session.CookieConfig{Name: "__Host-identity_logout_csrf", SameSite: http.SameSiteLaxMode})
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"success", "unselected", "expired-at-commit", "error-with-custody"} {
		t.Run(mode, func(t *testing.T) {
			c, owner, body, device := handlerFixture(t)
			c.PasswordPrimary = true
			if mode != "unselected" {
				c.LogoutCSRFCookie = &synchronizer
			}
			initial := c.Now()
			now := initial
			c.Now = func() time.Time { return now }
			owner.result = func(r mfa.TotpVerifyRequest) (mfa.TotpVerifyResult, error) {
				result := issuance(t, c, r)
				switch mode {
				case "error-with-custody":
					return result, identity.UnavailableError{}
				case "expired-at-commit":
					now = initial.Add(time.Minute)
				}
				return result, nil
			}
			h, err := NewTOTPVerifyHandler(c)
			if err != nil {
				t.Fatal(err)
			}
			r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "https://tenant.example/v1/mfa/totp-verify", strings.NewReader(body))
			r.RequestURI = r.URL.RequestURI()
			r.RemoteAddr = "127.0.0.1:4242"
			r.Header.Set("Content-Type", "application/json")
			r.Header.Set("Origin", string(c.Origin))
			r.AddCookie(&http.Cookie{Name: "__Host-identity_flow", Value: strings.Repeat("A", 43)})
			r.AddCookie(device)
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			var out TOTPVerifyResponse
			if json.Unmarshal(w.Body.Bytes(), &out) != nil {
				t.Fatal("invalid result JSON")
			}
			cookies := map[string]*http.Cookie{}
			for _, cookie := range w.Result().Cookies() {
				cookies[cookie.Name] = cookie
			}
			csrf := w.Header().Get("X-CSRF-Token")
			switch mode {
			case "success":
				readable := cookies["__Host-identity_logout_csrf"]
				if w.Code != 200 || !out.SignedIn || len(cookies) != 2 || cookies["__Host-identity_session"] == nil || readable == nil || csrf == "" {
					t.Fatal("fresh commit did not deliver the session and synchronizer cookies", w.Code, len(cookies))
				}
				if readable.Value != csrf || readable.HttpOnly || !readable.Secure || readable.Domain != "" || readable.Path != "/" || readable.SameSite != http.SameSiteLaxMode || strings.Contains(w.Body.String(), csrf) {
					t.Fatal("synchronizer cookie is not the readable host-only copy of X-CSRF-Token")
				}
			case "unselected":
				if w.Code != 200 || !out.SignedIn || len(cookies) != 1 || cookies["__Host-identity_session"] == nil {
					t.Fatal("unselected policy changed the original delivery", len(cookies))
				}
			default:
				if out.SignedIn || w.Header().Get("Set-Cookie") != "" || csrf != "" {
					t.Fatal("expired or failed completion delivered a cookie")
				}
			}
		})
	}
}

func TestTOTPHTTPLogoutCSRFCookieRefusesSharedNames(t *testing.T) {
	for _, name := range []string{"__Host-identity_session", "__Host-identity_flow", "__Host-identity_device", "__Host-identity_trusted_device"} {
		c, _, _, _ := handlerFixture(t)
		policy, err := session.NewCSRFCookiePolicy(session.CookieConfig{Name: name, SameSite: http.SameSiteLaxMode})
		if err != nil {
			continue
		}
		c.LogoutCSRFCookie = &policy
		if h, err := NewTOTPVerifyHandler(c); err == nil || h != nil {
			t.Fatal("synchronizer cookie reused another completion cookie name", name)
		}
	}
}

// The password/OTP completion delivers the same synchronizer cookie on a
// fresh commit, and refuses a synchronizer name that collides.
func TestOTPHTTPLogoutCSRFCookieOnlyWithFreshCommit(t *testing.T) {
	synchronizer, err := session.NewCSRFCookiePolicy(session.CookieConfig{Name: "__Host-identity_logout_csrf", SameSite: http.SameSiteLaxMode})
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"fresh", "error-with-custody"} {
		t.Run(mode, func(t *testing.T) {
			c, owner, _, body, device := otpHandlerFixture(t)
			c.LogoutCSRFCookie = &synchronizer
			owner.result = func(r mfa.OtpVerifyRequest) (mfa.OtpVerifyResult, error) {
				out := otpIssuance(t, c, r, "otp")
				if mode == "error-with-custody" {
					return out, identity.UnavailableError{}
				}
				return out, nil
			}
			h, err := NewOTPVerifyHandler(c)
			if err != nil {
				t.Fatal(err)
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, otpRequest(c, body, device))
			cookies := map[string]*http.Cookie{}
			for _, cookie := range w.Result().Cookies() {
				cookies[cookie.Name] = cookie
			}
			csrf := w.Header().Get("X-CSRF-Token")
			if mode == "fresh" {
				readable := cookies["__Host-identity_logout_csrf"]
				if w.Code != 200 || len(cookies) != 2 || readable == nil || readable.Value != csrf || csrf == "" || readable.HttpOnly {
					t.Fatal("fresh OTP completion did not deliver the readable synchronizer", w.Code, len(cookies))
				}
				return
			}
			if w.Header().Get("Set-Cookie") != "" || csrf != "" {
				t.Fatal("failed OTP completion delivered a cookie")
			}
		})
	}
	c, _, _, _, _ := otpHandlerFixture(t)
	collide, err := session.NewCSRFCookiePolicy(session.CookieConfig{Name: "__Host-identity_session", SameSite: http.SameSiteLaxMode})
	if err != nil {
		t.Fatal(err)
	}
	c.LogoutCSRFCookie = &collide
	if h, err := NewOTPVerifyHandler(c); err == nil || h != nil {
		t.Fatal("OTP synchronizer reused the session cookie name")
	}
}

// The security-key completion carries the policy into the shared completion
// owner: a colliding synchronizer name is refused at construction.
func TestSecurityKeyAssertVerifyLogoutCSRFCookieRefusesSessionName(t *testing.T) {
	c, _, _, _ := handlerFixture(t)
	collide, err := session.NewCSRFCookiePolicy(session.CookieConfig{Name: "__Host-identity_session", SameSite: http.SameSiteLaxMode})
	if err != nil {
		t.Fatal(err)
	}
	selected := SecurityKeyAssertVerifyConfig{Network: c.Network, Service: securityKeyVerifyStub{}, Rate: c.Rate, Origin: c.Origin, CallbackURL: c.CallbackURL, SessionCookie: c.SessionCookie, Device: c.Device, ActorID: c.ActorID, PolicyRevision: c.PolicyRevision, Audience: c.Audience, Now: c.Now, MaximumDuration: c.MaximumDuration}
	if h, err := NewSecurityKeyAssertVerifyHandler(selected); err != nil || h == nil {
		t.Fatal("security-key fixture is not a valid composition", err)
	}
	selected.LogoutCSRFCookie = &collide
	if h, err := NewSecurityKeyAssertVerifyHandler(selected); err == nil || h != nil {
		t.Fatal("security-key synchronizer reused the session cookie name")
	}
}

// securityKeyVerifyStub satisfies the constructor's owner check only; these
// rows never serve a request.
type securityKeyVerifyStub struct{}

func (securityKeyVerifyStub) AssertVerify(context.Context, mfa.SecurityKeyAssertVerifyRequest) (mfa.SecurityKeyAssertVerifyResult, error) {
	return mfa.SecurityKeyAssertVerifyResult{}, identity.UnavailableError{}
}

func (securityKeyVerifyStub) SecurityKeyVerificationRateSource(context.Context, mfa.SecurityKeyAssertVerifyRequest) (identity.UserID, string, time.Duration, error) {
	return "", "", 0, identity.UnavailableError{}
}

// The username/password and phone/password TOTP routes also deliver the
// selected synchronizer on a fresh commit: both produce password-primary MFA
// sessions the OAuth issuer admits.
func TestPasswordVariantTOTPRoutesDeliverLogoutCSRFCookie(t *testing.T) {
	synchronizer, err := session.NewCSRFCookiePolicy(session.CookieConfig{Name: "__Host-identity_logout_csrf", SameSite: http.SameSiteLaxMode})
	if err != nil {
		t.Fatal(err)
	}
	for _, variant := range []string{"username", "phone-password"} {
		t.Run(variant, func(t *testing.T) {
			c, owner, body, device := handlerFixture(t)
			c.LogoutCSRFCookie = &synchronizer
			selected := c
			selected.PasswordPrimary = true
			owner.result = func(r mfa.TotpVerifyRequest) (mfa.TotpVerifyResult, error) {
				return issuance(t, selected, r), nil
			}
			selection := FeatureConfig{UsernameTOTPVerify: &c}
			if variant == "phone-password" {
				selection = FeatureConfig{PhonePasswordTOTPVerify: &c}
			}
			feature, err := NewFeature(selection)
			if err != nil {
				t.Fatal(err)
			}
			ops, err := identityhttp.NewOperationDescriptors(identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
			if err != nil || len(ops) != 1 {
				t.Fatal("selected verification operation missing", err)
			}
			r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "https://tenant.example/v1/mfa/totp-verify", strings.NewReader(body))
			r.RequestURI = r.URL.RequestURI()
			r.RemoteAddr = "127.0.0.1:4242"
			r.Header.Set("Content-Type", "application/json")
			r.Header.Set("Origin", string(c.Origin))
			r.Header.Set("X-MFA-Variant", variant)
			r.AddCookie(&http.Cookie{Name: "__Host-identity_flow", Value: strings.Repeat("A", 43)})
			r.AddCookie(device)
			w := httptest.NewRecorder()
			ops[0].Handler.ServeHTTP(w, r)
			cookies := map[string]*http.Cookie{}
			for _, cookie := range w.Result().Cookies() {
				cookies[cookie.Name] = cookie
			}
			readable, csrf := cookies["__Host-identity_logout_csrf"], w.Header().Get("X-CSRF-Token")
			if w.Code != 200 || len(cookies) != 2 || cookies["__Host-identity_session"] == nil || readable == nil || csrf == "" || readable.Value != csrf || readable.HttpOnly {
				t.Fatal(variant, "route did not deliver the readable synchronizer beside the session", w.Code, len(cookies))
			}
		})
	}
}
