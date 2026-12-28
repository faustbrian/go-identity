package mfahttp

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/mfa"
	"github.com/faustbrian/go-identity/session"
)

func TestTOTPDeliveryNeverSubstitutesPasskeyPasswordOrMagicPrimary(t *testing.T) {
	for _, selected := range []string{"passkey", "password", "magic", "phone-otp", "oauth"} {
		for _, returned := range []string{"passkey", "password", "magic", "phone-otp", "oauth"} {
			t.Run(selected+"/"+returned, func(t *testing.T) {
				c, owner, body, device := handlerFixture(t)
				c.PasskeyPrimary, c.PasswordPrimary, c.PhoneOTPPrimary, c.OAuthPrimary = selected == "passkey", selected == "password", selected == "phone-otp", selected == "oauth"
				owner.result = func(r mfa.TotpVerifyRequest) (mfa.TotpVerifyResult, error) {
					profile := c
					profile.PasskeyPrimary, profile.PasswordPrimary, profile.PhoneOTPPrimary, profile.OAuthPrimary = returned == "passkey", returned == "password", returned == "phone-otp", returned == "oauth"
					return issuance(t, profile, r), nil
				}
				h, err := NewTOTPVerifyHandler(c)
				if err != nil {
					t.Fatal(err)
				}
				r := httptest.NewRequest(http.MethodPost, "https://tenant.example/v1/mfa/totp-verify", strings.NewReader(body))
				r.RequestURI, r.RemoteAddr = r.URL.RequestURI(), "127.0.0.1:4242"
				r.Header.Set("Content-Type", "application/json")
				r.Header.Set("Origin", string(c.Origin))
				r.AddCookie(&http.Cookie{Name: "__Host-identity_flow", Value: strings.Repeat("A", 43)})
				r.AddCookie(device)
				w := httptest.NewRecorder()
				h.ServeHTTP(w, r)
				var out TOTPVerifyResponse
				if json.Unmarshal(w.Body.Bytes(), &out) != nil {
					t.Fatal("completion response malformed")
				}
				if selected == returned {
					if w.Code != 200 || !out.SignedIn || w.Header().Get("Set-Cookie") == "" || w.Header().Get("X-CSRF-Token") == "" {
						t.Fatal("matching original MFA provenance lost delivery", w.Code)
					}
				} else if w.Code == 200 || out.SignedIn || out.SessionID != "" || w.Header().Get("Set-Cookie") != "" || w.Header().Get("X-CSRF-Token") != "" {
					t.Fatal("completion substituted another primary's MFA session", w.Code)
				}
			})
		}
	}
	c, _, _, _ := handlerFixture(t)
	c.PasskeyPrimary, c.PasswordPrimary = true, true
	if h, err := NewTOTPVerifyHandler(c); err == nil || h != nil {
		t.Fatal("ambiguous primary delivery policy was selected")
	}
	for name, mutate := range map[string]func(*TOTPVerifyConfig){
		"password":       func(c *TOTPVerifyConfig) { c.PasswordPrimary = true },
		"passkey":        func(c *TOTPVerifyConfig) { c.PasskeyPrimary = true },
		"trusted-device": func(c *TOTPVerifyConfig) { c.TrustedDevice = true },
	} {
		c, _, _, _ := handlerFixture(t)
		c.PhoneOTPPrimary = true
		mutate(&c)
		if h, err := NewTOTPVerifyHandler(c); err == nil || h != nil {
			t.Fatal("phone SMS-code primary combined with", name)
		}
	}
}

func TestOAuthPrimaryRefusesEveryOtherSelection(t *testing.T) {
	for name, mutate := range map[string]func(*TOTPVerifyConfig){
		"password":       func(c *TOTPVerifyConfig) { c.PasswordPrimary = true },
		"passkey":        func(c *TOTPVerifyConfig) { c.PasskeyPrimary = true },
		"phone-otp":      func(c *TOTPVerifyConfig) { c.PhoneOTPPrimary = true },
		"trusted-device": func(c *TOTPVerifyConfig) { c.TrustedDevice = true },
	} {
		c, _, _, _ := handlerFixture(t)
		c.OAuthPrimary = true
		mutate(&c)
		if h, err := NewTOTPVerifyHandler(c); err == nil || h != nil {
			t.Fatal("OAuth primary combined with", name)
		}
	}
	c, _, _, _ := handlerFixture(t)
	c.OAuthPrimary = true
	for name, selected := range map[string]FeatureConfig{
		"magic-link":     {TOTPVerify: &c},
		"password":       {PasswordTOTPVerify: &c},
		"verification":   {VerificationTOTPVerify: &c},
		"username":       {UsernameTOTPVerify: &c},
		"passkey":        {PasskeyTOTPVerify: &c},
		"phone-otp":      {PhoneOTPTOTPVerify: &c},
		"phone-password": {PhonePasswordTOTPVerify: &c},
	} {
		if _, err := NewFeature(selected); err == nil {
			t.Fatal("an OAuth primary selection was accepted by the", name, "variant")
		}
	}
}

func TestOAuthTOTPFeatureRequiresExactExplicitVariant(t *testing.T) {
	for _, variant := range []string{"oauth", "", "password", "passkey", "phone-otp", "duplicate"} {
		t.Run(variant, func(t *testing.T) {
			c, owner, body, device := handlerFixture(t)
			f, err := NewFeature(FeatureConfig{OAuthTOTPVerify: &c})
			if err != nil {
				t.Fatal(err)
			}
			ops, err := identityhttp.NewOperationDescriptors(identityhttp.FeatureServices{Features: []identityhttp.Feature{f}})
			if err != nil || len(ops) != 1 {
				t.Fatal("selected OAuth completion operation missing", err)
			}
			r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "https://tenant.example/v1/mfa/totp-verify", strings.NewReader(body))
			r.RequestURI, r.RemoteAddr = r.URL.RequestURI(), "127.0.0.1:4242"
			r.Header.Set("Content-Type", "application/json")
			r.Header.Set("Origin", string(c.Origin))
			if variant != "" {
				r.Header.Set("X-MFA-Variant", variant)
			}
			if variant == "duplicate" {
				r.Header["X-MFA-Variant"] = []string{"oauth", "oauth"}
			}
			r.AddCookie(&http.Cookie{Name: "__Host-identity_flow", Value: strings.Repeat("A", 43)})
			r.AddCookie(device)
			w := httptest.NewRecorder()
			ops[0].Handler.ServeHTTP(w, r)
			if variant == "oauth" {
				if w.Code != http.StatusConflict || owner.calls != 1 {
					t.Fatal("explicit oauth variant did not reach its native replay observation", w.Code)
				}
			} else if w.Code != http.StatusBadRequest || owner.calls != 0 || owner.reads != 0 || owner.rate.calls != 0 {
				t.Fatal("unselected primary or ambiguous variant reached native authority", w.Code)
			}
		})
	}
	c, _, _, _ := handlerFixture(t)
	c.PasskeyPrimary = true
	if _, err := NewFeature(FeatureConfig{OAuthTOTPVerify: &c}); err == nil {
		t.Fatal("OAuth completion accepted another primary's selection")
	}
}

func TestPasskeyTOTPFeatureRequiresExactExplicitVariant(t *testing.T) {
	for _, variant := range []string{"passkey", "", "password", "verification", "duplicate", "case-duplicate"} {
		t.Run(variant, func(t *testing.T) {
			c, owner, body, device := handlerFixture(t)
			f, err := NewFeature(FeatureConfig{PasskeyTOTPVerify: &c})
			if err != nil {
				t.Fatal(err)
			}
			ops, err := identityhttp.NewOperationDescriptors(identityhttp.FeatureServices{Features: []identityhttp.Feature{f}})
			if err != nil || len(ops) != 1 {
				t.Fatal("selected passkey completion operation missing", err)
			}
			r := httptest.NewRequest(http.MethodPost, "https://tenant.example/v1/mfa/totp-verify", strings.NewReader(body))
			r.RequestURI, r.RemoteAddr = r.URL.RequestURI(), "127.0.0.1:4242"
			r.Header.Set("Content-Type", "application/json")
			r.Header.Set("Origin", string(c.Origin))
			if variant != "" {
				r.Header.Set("X-MFA-Variant", variant)
			}
			if variant == "duplicate" {
				r.Header["X-MFA-Variant"] = []string{"passkey", "passkey"}
			}
			if variant == "case-duplicate" {
				r.Header["X-MFA-Variant"], r.Header["x-mfa-variant"] = []string{"passkey"}, []string{"passkey"}
			}
			r.AddCookie(&http.Cookie{Name: "__Host-identity_flow", Value: strings.Repeat("A", 43)})
			r.AddCookie(device)
			w := httptest.NewRecorder()
			ops[0].Handler.ServeHTTP(w, r)
			if variant == "passkey" {
				if w.Code != 409 || owner.calls != 1 {
					t.Fatal("explicit passkey variant did not reach its native replay observation", w.Code)
				}
			} else if w.Code != 400 || owner.calls != 0 || owner.reads != 0 || owner.rate.calls != 0 {
				t.Fatal("unselected primary or ambiguous variant reached native authority", w.Code)
			}
		})
	}
}

func TestPhoneOTPTOTPFeatureRequiresExactExplicitVariant(t *testing.T) {
	for _, variant := range []string{"phone-otp", "", "password", "passkey", "duplicate"} {
		t.Run(variant, func(t *testing.T) {
			c, owner, body, device := handlerFixture(t)
			f, err := NewFeature(FeatureConfig{PhoneOTPTOTPVerify: &c})
			if err != nil {
				t.Fatal(err)
			}
			ops, err := identityhttp.NewOperationDescriptors(identityhttp.FeatureServices{Features: []identityhttp.Feature{f}})
			if err != nil || len(ops) != 1 {
				t.Fatal("selected phone OTP completion operation missing", err)
			}
			r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "https://tenant.example/v1/mfa/totp-verify", strings.NewReader(body))
			r.RequestURI, r.RemoteAddr = r.URL.RequestURI(), "127.0.0.1:4242"
			r.Header.Set("Content-Type", "application/json")
			r.Header.Set("Origin", string(c.Origin))
			if variant != "" {
				r.Header.Set("X-MFA-Variant", variant)
			}
			if variant == "duplicate" {
				r.Header["X-MFA-Variant"] = []string{"phone-otp", "phone-otp"}
			}
			r.AddCookie(&http.Cookie{Name: "__Host-identity_flow", Value: strings.Repeat("A", 43)})
			r.AddCookie(device)
			w := httptest.NewRecorder()
			ops[0].Handler.ServeHTTP(w, r)
			if variant == "phone-otp" {
				if w.Code != http.StatusConflict || owner.calls != 1 {
					t.Fatal("explicit phone-otp variant did not reach its native replay observation", w.Code)
				}
			} else if w.Code != http.StatusBadRequest || owner.calls != 0 || owner.reads != 0 || owner.rate.calls != 0 {
				t.Fatal("unselected primary or ambiguous variant reached native authority", w.Code)
			}
		})
	}
	c, _, _, _ := handlerFixture(t)
	c.PasskeyPrimary = true
	if _, err := NewFeature(FeatureConfig{PhoneOTPTOTPVerify: &c}); err == nil {
		t.Fatal("phone OTP completion accepted another primary's selection")
	}
}

func TestPhoneOTPPrimaryStaysInItsOwnSlot(t *testing.T) {
	for name, build := range map[string]func(*TOTPVerifyConfig) FeatureConfig{
		"magic-link":   func(c *TOTPVerifyConfig) FeatureConfig { return FeatureConfig{TOTPVerify: c} },
		"verification": func(c *TOTPVerifyConfig) FeatureConfig { return FeatureConfig{VerificationTOTPVerify: c} },
		"password":     func(c *TOTPVerifyConfig) FeatureConfig { return FeatureConfig{PasswordTOTPVerify: c} },
		"username":     func(c *TOTPVerifyConfig) FeatureConfig { return FeatureConfig{UsernameTOTPVerify: c} },
		"passkey":      func(c *TOTPVerifyConfig) FeatureConfig { return FeatureConfig{PasskeyTOTPVerify: c} },
	} {
		control, _, _, _ := handlerFixture(t)
		if _, err := NewFeature(build(&control)); err != nil {
			t.Fatal("control fixture does not build the", name, "slot", err)
		}
		c, _, _, _ := handlerFixture(t)
		c.PhoneOTPPrimary = true
		if _, err := NewFeature(build(&c)); err == nil {
			t.Fatal("phone SMS-code primary accepted in the", name, "slot")
		}
	}
}

func TestPhoneOTPTOTPRequiresExactOrigin(t *testing.T) {
	for _, origin := range []string{"", "https://foreign.example"} {
		c, owner, body, device := handlerFixture(t)
		f, err := NewFeature(FeatureConfig{PhoneOTPTOTPVerify: &c})
		if err != nil {
			t.Fatal(err)
		}
		ops, err := identityhttp.NewOperationDescriptors(identityhttp.FeatureServices{Features: []identityhttp.Feature{f}})
		if err != nil || len(ops) != 1 {
			t.Fatal(err)
		}
		r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "https://tenant.example/v1/mfa/totp-verify", strings.NewReader(body))
		r.RequestURI, r.RemoteAddr = r.URL.RequestURI(), "127.0.0.1:4242"
		r.Header.Set("Content-Type", "application/json")
		if origin != "" {
			r.Header.Set("Origin", origin)
		}
		r.Header.Set("X-MFA-Variant", "phone-otp")
		r.AddCookie(&http.Cookie{Name: "__Host-identity_flow", Value: strings.Repeat("A", 43)})
		r.AddCookie(device)
		w := httptest.NewRecorder()
		ops[0].Handler.ServeHTTP(w, r)
		if w.Code == http.StatusOK || owner.calls != 0 || owner.reads != 0 || w.Header().Get("Set-Cookie") != "" || w.Header().Get("X-CSRF-Token") != "" {
			t.Fatal("phone-otp completion admitted a missing or foreign Origin", origin, w.Code)
		}
	}
}

// Tripwire: the session record constructor itself refuses a phone OTP primary
// whose factor names another command, so delivery never sees such a session.
// If the constructor ever admits it, delivery must still refuse it.
func TestPhoneOTPMFASessionConstructorRefusesForeignPrimaryFactor(t *testing.T) {
	c, owner, body, device := handlerFixture(t)
	c.PhoneOTPPrimary = true
	owner.result = func(r mfa.TotpVerifyRequest) (mfa.TotpVerifyResult, error) {
		out := issuance(t, c, r)
		spec, _ := out.Session.Session.Bindings()
		primary, _ := out.Session.Session.OTPAuthentication().Bindings()
		factor, _ := out.Session.Session.MFAAuthentication().Bindings()
		csrf := out.Session.Session.CSRFState()
		primary.CommandID = "BgYGBgYGBgYGBgYGBgYGBg"
		otp, err := session.NewOTPAuthentication(primary)
		if err != nil {
			t.Fatal(err)
		}
		metadata, err := session.NewMFAAuthentication(factor)
		if err != nil {
			t.Fatal(err)
		}
		out.Session.Session, err = session.NewSessionWithOTPMFAAndCSRF(spec, otp, metadata, csrf)
		if !errors.Is(err, session.ErrInvalidSession) {
			t.Fatal("session constructor admitted a factor naming another primary", err)
		}
		return mfa.TotpVerifyResult{}, err
	}
	h, err := NewTOTPVerifyHandler(c)
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "https://tenant.example/v1/mfa/totp-verify", strings.NewReader(body))
	r.RequestURI, r.RemoteAddr = r.URL.RequestURI(), "127.0.0.1:4242"
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Origin", string(c.Origin))
	r.AddCookie(&http.Cookie{Name: "__Host-identity_flow", Value: strings.Repeat("A", 43)})
	r.AddCookie(device)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if owner.calls != 1 || w.Code == http.StatusOK || w.Header().Get("Set-Cookie") != "" || w.Header().Get("X-CSRF-Token") != "" {
		t.Fatal("phone OTP session whose factor names another primary was delivered", owner.calls, w.Code)
	}
}
