package mfahttp

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	identityhttp "github.com/faustbrian/go-identity/http"
)

// The OTP routes dispatch an absent variant to the login arm, singleton
// "step-up" and "oauth" to their own arms, and refuse anything else or an
// unselected arm; "oauth" never falls back to the password-origin arm.
func TestOTPDispatchSelectsTheOAuthArm(t *testing.T) {
	called := ""
	arm := func(name string) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { called = name; w.WriteHeader(http.StatusNoContent) })
	}
	serve := func(h *stepUpDispatch, values ...string) (string, int) {
		t.Helper()
		called = ""
		r := httptest.NewRequest(http.MethodPost, "/v1/mfa/otp-verify", nil)
		for _, v := range values {
			r.Header.Add("X-MFA-Variant", v)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return called, w.Code
	}
	all := &stepUpDispatch{login: arm("login"), stepup: arm("step-up"), oauth: arm("oauth")}
	for _, row := range []struct {
		values []string
		want   string
	}{{nil, "login"}, {[]string{"step-up"}, "step-up"}, {[]string{"oauth"}, "oauth"}, {[]string{"oauth", "oauth"}, ""}, {[]string{"password"}, ""}, {[]string{"OAUTH"}, ""}} {
		if got, _ := serve(all, row.values...); got != row.want {
			t.Fatal("OTP variant dispatch", row.values, got, row.want)
		}
	}
	if got, code := serve(&stepUpDispatch{login: arm("login")}, "oauth"); got != "" || code == http.StatusNoContent {
		t.Fatal("an unselected OAuth arm fell back to the login arm", got, code)
	}
	if got, _ := serve(&stepUpDispatch{oauth: arm("oauth")}); got != "" {
		t.Fatal("the OAuth arm answered an absent variant", got)
	}
}

// Selecting the OAuth OTP arms builds both routes with a valid wire whose
// X-MFA-Variant enum names "oauth", required only without a login arm.
func TestOAuthOTPFeatureRoutesDocumentTheVariant(t *testing.T) {
	c, _, _, clock, _ := uriFixture(t)
	stepOwner := &otpStepUpOwner{until: clock.now.Add(10 * time.Second)}
	stepUp := otpStepUpHTTPConfig(t, stepOwner, c, clock)
	send, _, _, _ := otpSendFixture(t)
	verify, _, _, _, _ := otpHandlerFixture(t)
	oauthSend, oauthVerify := send, verify
	for name, row := range map[string]struct {
		features FeatureConfig
		required bool
	}{
		"oauth only":            {FeatureConfig{OAuthOTPSend: &oauthSend, OAuthOTPVerify: &oauthVerify}, true},
		"beside the login arm":  {FeatureConfig{OTPSend: &send, OTPVerify: &verify, OAuthOTPSend: &oauthSend, OAuthOTPVerify: &oauthVerify}, false},
		"beside step-up only":   {FeatureConfig{OTPActiveStepUp: &stepUp, OAuthOTPSend: &oauthSend, OAuthOTPVerify: &oauthVerify}, true},
		"beside login, step-up": {FeatureConfig{OTPActiveStepUp: &stepUp, OTPSend: &send, OTPVerify: &verify, OAuthOTPSend: &oauthSend, OAuthOTPVerify: &oauthVerify}, false},
	} {
		feature, err := NewFeature(row.features)
		if err != nil {
			t.Fatal("OAuth OTP feature refused", name, err)
		}
		ops, err := identityhttp.NewOperationDescriptors(identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
		if err != nil {
			t.Fatal("OAuth OTP operations invalid", name, err)
		}
		seen := map[string]bool{}
		for _, op := range ops {
			id := op.Record.OperationID
			if id != "identity.mfa.otp-send" && id != "identity.mfa.otp-verify" {
				continue
			}
			seen[id] = true
			var definition map[string]any
			if op.Wire == nil || json.Unmarshal(op.Wire.Definition, &definition) != nil {
				t.Fatal("OAuth OTP wire missing", name, id)
			}
			variant := false
			for _, value := range definition["parameters"].([]any) {
				p := value.(map[string]any)
				if p["name"] != "X-MFA-Variant" {
					continue
				}
				variant = true
				enum, _ := p["schema"].(map[string]any)["enum"].([]any)
				if !slices.Contains(enum, any("oauth")) || p["required"] != row.required {
					t.Fatal("X-MFA-Variant does not document the OAuth arm", name, id, enum, p["required"])
				}
			}
			if !variant {
				t.Fatal("OAuth OTP wire has no X-MFA-Variant", name, id)
			}
		}
		if !seen["identity.mfa.otp-send"] || !seen["identity.mfa.otp-verify"] {
			t.Fatal("OAuth OTP routes missing", name, seen)
		}
		if _, _, err := identityhttp.NewRouter(identityhttp.TransportPolicy{Network: c.Network, HandlerTimeout: time.Second, Document: identityhttp.DocumentConfig{Title: "OAuth OTP", Version: "1"}}, ops, nil); err != nil {
			t.Fatal("OAuth OTP wire or router invalid", name, err)
		}
	}
}
