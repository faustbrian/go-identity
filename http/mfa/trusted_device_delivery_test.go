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

func trustedDeviceRequest(c TOTPVerifyConfig, body string, device *http.Cookie) *http.Request {
	r := httptest.NewRequest(http.MethodPost, "https://tenant.example/v1/mfa/totp-verify", strings.NewReader(body))
	r.RequestURI = r.URL.RequestURI()
	r.RemoteAddr = "127.0.0.1:4242"
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Origin", string(c.Origin))
	r.AddCookie(&http.Cookie{Name: "__Host-identity_flow", Value: strings.Repeat("A", 43)})
	r.AddCookie(device)
	return r
}

func trustedDeviceCredential(t *testing.T, expiry time.Time) mfa.TrustedDeviceCredential {
	t.Helper()
	token, err := session.NewToken(32)
	if err != nil {
		t.Fatal(err)
	}
	credential, err := mfa.NewTrustedDeviceCredential(token, expiry)
	if err != nil {
		t.Fatal(err)
	}
	return credential
}

func TestTOTPHTTPTrustedDeviceRequiresExplicitPasswordSelection(t *testing.T) {
	for _, mode := range []string{"email-primary", "passkey-primary", "recovery", "otp", "session-cookie-collision"} {
		t.Run(mode, func(t *testing.T) {
			c, owner, _, _ := handlerFixture(t)
			c.PasswordPrimary, c.TrustedDevice = true, true
			var recovery RecoveryUseService
			var otp OTPVerifyService
			switch mode {
			case "email-primary":
				c.PasswordPrimary = false
			case "passkey-primary":
				c.PasswordPrimary, c.PasskeyPrimary = false, true
			case "recovery":
				recovery = &recoveryNative{rate: owner.rate}
			case "otp":
				otp = &otpNative{rate: owner.rate}
			case "session-cookie-collision":
				var err error
				c.SessionCookie, err = session.NewCookiePolicy(session.CookieConfig{Name: "__Host-identity_trusted_device", SameSite: http.SameSiteLaxMode})
				if err != nil {
					t.Fatal(err)
				}
			}
			if h, err := newNativeCompletionHandler(c, recovery, otp, nil, nil); err == nil || h != nil {
				t.Fatal("unsupported primary or cookie scope acquired trusted-device delivery")
			}
		})
	}
}

func TestTOTPHTTPTrustedDeviceFreshCommitDeliversDistinctFixedCookies(t *testing.T) {
	c, owner, body, device := handlerFixture(t)
	c.PasswordPrimary, c.TrustedDevice = true, true
	body = strings.Replace(body, `"trustDevice":false`, `"trustDevice":true`, 1)
	expiry := c.Now().Add(30 * 24 * time.Hour)
	credential := trustedDeviceCredential(t, expiry)
	owner.result = func(r mfa.TotpVerifyRequest) (mfa.TotpVerifyResult, error) {
		if !r.TrustDevice {
			t.Fatal("explicit trust-device input was discarded")
		}
		result := issuance(t, c, r)
		result.TrustedDevice = credential
		return result, nil
	}
	h, err := NewTOTPVerifyHandler(c)
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, trustedDeviceRequest(c, body, device))
	var out TOTPVerifyResponse
	if json.Unmarshal(w.Body.Bytes(), &out) != nil || w.Code != http.StatusOK || !out.SignedIn || out.CommitOutcome != "committed" || w.Header().Get("X-CSRF-Token") == "" {
		t.Fatal("fresh committed password/TOTP delivery failed", w.Code)
	}
	cookies := w.Result().Cookies()
	if len(cookies) != 2 || len(w.Result().Header.Values("Set-Cookie")) != 2 {
		t.Fatal("session and trusted device did not receive distinct cookie headers")
	}
	seen := make(map[string]bool)
	for _, cookie := range cookies {
		if seen[cookie.Name] || cookie.Value == "" || cookie.Domain != "" || cookie.Path != "/" || !cookie.Secure || !cookie.HttpOnly || cookie.SameSite != http.SameSiteLaxMode || cookie.Partitioned || strings.Contains(w.Body.String(), cookie.Value) {
			t.Fatal("duplicate, unsafe or JSON-exposed credential")
		}
		seen[cookie.Name] = true
		if cookie.Name == "__Host-identity_trusted_device" && (!cookie.Expires.Equal(expiry) || cookie.MaxAge != 30*24*60*60) {
			t.Fatal("trusted-device deadline was shortened to the session lifetime or renewed")
		}
	}
	if !seen["__Host-identity_session"] || !seen["__Host-identity_trusted_device"] || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("credential cookie scopes or no-store protection changed")
	}
	token, originalExpiry, err := credential.Bindings()
	if err != nil || !originalExpiry.Equal(expiry) {
		t.Fatal("transport changed original custody", err)
	}
	if _, err := token.Reveal(); err == nil {
		t.Fatal("delivery left another reveal permission")
	}
}

func TestTOTPHTTPTrustedDeviceRejectsMissingUnsolicitedOrUncertainCustody(t *testing.T) {
	for _, mode := range []string{"default-denial", "missing", "unsolicited", "unrequested", "error-with-custody", "replayed", "unknown", "lost-ack", "expired", "already-revealed", "no-request"} {
		t.Run(mode, func(t *testing.T) {
			c, owner, body, device := handlerFixture(t)
			c.PasswordPrimary, c.TrustedDevice = true, mode != "default-denial" && mode != "unsolicited"
			if mode != "unsolicited" && mode != "unrequested" && mode != "no-request" {
				body = strings.Replace(body, `"trustDevice":false`, `"trustDevice":true`, 1)
			}
			owner.result = func(r mfa.TotpVerifyRequest) (mfa.TotpVerifyResult, error) {
				result := issuance(t, c, r)
				if mode == "missing" || mode == "no-request" {
					return result, nil
				}
				expiry := c.Now().Add(30 * 24 * time.Hour)
				if mode == "expired" {
					expiry = c.Now()
				}
				result.TrustedDevice = trustedDeviceCredential(t, expiry)
				switch mode {
				case "error-with-custody", "lost-ack":
					return result, identity.UnavailableError{}
				case "replayed":
					result.Session.Replayed = true
				case "unknown":
					result.Outcome, result.Session.CommitOutcome = identity.CommitOutcomeUnknown, identity.CommitOutcomeUnknown
				case "already-revealed":
					token, _, err := result.TrustedDevice.Bindings()
					if err != nil {
						t.Fatal(err)
					}
					if _, err := token.Reveal(); err != nil {
						t.Fatal(err)
					}
				}
				return result, nil
			}
			h, err := NewTOTPVerifyHandler(c)
			if err != nil {
				t.Fatal(err)
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, trustedDeviceRequest(c, body, device))
			var out TOTPVerifyResponse
			if json.Unmarshal(w.Body.Bytes(), &out) != nil {
				t.Fatal("invalid response JSON")
			}
			if mode == "no-request" {
				if w.Code != http.StatusOK || !out.SignedIn || len(w.Result().Cookies()) != 1 || w.Result().Cookies()[0].Name != "__Host-identity_session" {
					t.Fatal("opt-in configuration required a trusted-device request")
				}
				return
			}
			if w.Code == http.StatusOK || out.SignedIn || out.SessionID != "" || len(w.Result().Header.Values("Set-Cookie")) != 0 || w.Header().Get("X-CSRF-Token") != "" || w.Header().Get("Cache-Control") != "no-store" {
				t.Fatal("unrequested, absent or uncertain trusted-device result delivered credentials", mode, w.Code)
			}
			if mode == "default-denial" && owner.calls != 0 {
				t.Fatal("default-denied trust-device input reached native issuance")
			}
		})
	}
}

func TestTOTPHTTPTrustedDeviceFinalBoundaryProtectsBothCookies(t *testing.T) {
	for _, mode := range []string{"expired-at-commit", "cancelled-at-commit", "failed-status", "injected-headers"} {
		t.Run(mode, func(t *testing.T) {
			c, owner, body, device := handlerFixture(t)
			c.PasswordPrimary, c.TrustedDevice = true, true
			body = strings.Replace(body, `"trustDevice":false`, `"trustDevice":true`, 1)
			now := c.Now()
			c.Now = func() time.Time { return now }
			expiry := now.Add(10 * time.Second)
			owner.result = func(r mfa.TotpVerifyRequest) (mfa.TotpVerifyResult, error) {
				result := issuance(t, c, r)
				result.TrustedDevice = trustedDeviceCredential(t, expiry)
				return result, nil
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			middleware := []identityhttp.MiddlewareDescriptor{{Owner: "identity/mfa", Middleware: identityhttp.Middleware{Name: "trusted-device-final-boundary", Phase: identityhttp.MiddlewareBeforeHandler, Order: 1, Handler: func(next http.Handler) http.Handler {
				return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					wrapped := commitWriter{ResponseWriter: w}
					switch mode {
					case "expired-at-commit":
						wrapped.before = func() { now = expiry }
					case "cancelled-at-commit":
						wrapped.before = cancel
					case "failed-status":
						wrapped.status = http.StatusServiceUnavailable
					case "injected-headers":
						w.Header().Add("Set-Cookie", "__Host-identity_trusted_device=injected")
						w.Header().Set("Trailer", "Set-Cookie")
						w.Header().Set(http.TrailerPrefix+"Set-Cookie", "injected")
					}
					next.ServeHTTP(wrapped, r)
					w.Header().Add("Set-Cookie", "__Host-identity_trusted_device=late-injected")
					w.Header().Set(http.TrailerPrefix+"Set-Cookie", "late-injected")
				})
			}}}}
			h, err := NewTOTPVerifyHandlerWithMiddleware(c, middleware)
			if err != nil {
				t.Fatal(err)
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, trustedDeviceRequest(c, body, device).WithContext(ctx))
			if mode == "injected-headers" {
				if w.Code != http.StatusOK || len(w.Result().Cookies()) != 2 || len(w.Header().Values("Set-Cookie")) != 2 || w.Header().Get("X-CSRF-Token") == "" {
					t.Fatal("final response lost or duplicated owned credential headers", w.Code)
				}
				for _, cookie := range w.Result().Cookies() {
					if strings.Contains(cookie.Value, "injected") {
						t.Fatal("middleware replaced an owned credential")
					}
				}
			} else if w.Code != http.StatusServiceUnavailable || w.Header().Get("Set-Cookie") != "" || w.Header().Get("X-CSRF-Token") != "" {
				t.Fatal("final expiry, cancellation or status allowed credential delivery", w.Code)
			}
			if len(w.Result().Trailer) != 0 || w.Header().Get("Trailer") != "" || w.Header().Get(http.TrailerPrefix+"Set-Cookie") != "" || w.Header().Get("Cache-Control") != "no-store" {
				t.Fatal("credential trailer or cacheable response escaped final protection")
			}
		})
	}
}
