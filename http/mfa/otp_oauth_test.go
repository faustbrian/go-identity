package mfahttp

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/mfa"
	"github.com/faustbrian/go-identity/session"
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
		r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/v1/mfa/otp-verify", nil)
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

// The real OAuth OTP arms, reached through the feature's route dispatch, own
// the singleton X-MFA-Variant: oauth value: it reaches the native owner, while
// an absent, other, duplicate or case-variant header is refused before native
// work. The password-origin arms still refuse the oauth header.
func TestOAuthOTPArmsReachNativeOnlyUnderTheOAuthVariant(t *testing.T) {
	route := func(t *testing.T, features FeatureConfig, operation string) http.Handler {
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
			if op.Record.OperationID == operation {
				return op.Handler
			}
		}
		t.Fatal("route missing", operation)
		return nil
	}
	for _, row := range []struct {
		name    string
		variant []string
		native  bool
	}{{"oauth", []string{"oauth"}, true}, {"absent", nil, false}, {"password", []string{"password"}, false}, {"duplicate", []string{"oauth", "oauth"}, false}, {"case", []string{"OAuth"}, false}} {
		t.Run("verify "+row.name, func(t *testing.T) {
			c, owner, _, body, device := otpHandlerFixture(t)
			h := route(t, FeatureConfig{OAuthOTPVerify: &c}, "identity.mfa.otp-verify")
			r := otpRequest(c, body, device)
			for _, v := range row.variant {
				r.Header.Add("X-MFA-Variant", v)
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if (owner.calls > 0) != row.native {
				t.Fatal("OAuth OTP verify native reach", row.variant, owner.calls, w.Code)
			}
		})
		t.Run("send "+row.name, func(t *testing.T) {
			c, owner, body, device := otpSendFixture(t)
			h := route(t, FeatureConfig{OAuthOTPSend: &c}, "identity.mfa.otp-send")
			r := otpSendRequest(c, body, device)
			for _, v := range row.variant {
				r.Header.Add("X-MFA-Variant", v)
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if (owner.calls > 0) != row.native {
				t.Fatal("OAuth OTP send native reach", row.variant, owner.calls, w.Code)
			}
		})
	}
	// The password-origin verify arm never accepts the OAuth variant itself.
	c, owner, _, body, device := otpHandlerFixture(t)
	h, err := NewOTPVerifyHandler(c)
	if err != nil {
		t.Fatal(err)
	}
	r := otpRequest(c, body, device)
	r.Header.Set("X-MFA-Variant", "oauth")
	h.ServeHTTP(httptest.NewRecorder(), r)
	if owner.calls != 0 {
		t.Fatal("the password-origin OTP arm accepted the OAuth variant")
	}
}

// The OTP verify arms never substitute provenance: the password arm delivers
// only a password-primary OTP session and the OAuth arm only an OAuth-primary
// one, each with factor method "otp"; selecting both or neither is refused.
func TestOTPDeliveryNeverSubstitutesPasswordOrOAuthPrimary(t *testing.T) {
	issue := func(t *testing.T, c OTPVerifyConfig, r mfa.OtpVerifyRequest, primary string) mfa.OtpVerifyResult {
		t.Helper()
		base := TOTPVerifyConfig{PasswordPrimary: primary == "password", OAuthPrimary: primary == "oauth", Now: c.Now, Audience: c.Audience, SessionCookie: c.SessionCookie}
		issued := issuance(t, base, mfa.TotpVerifyRequest{TenantID: r.TenantID, CommandID: r.CommandID, ChallengeID: mfa.ChallengeID(r.ContinuationID), FactorID: "BAQEBAQEBAQEBAQEBAQEBA"})
		factor, _ := issued.Session.Session.MFAAuthentication().Bindings()
		factor.Method = "otp"
		metadata, err := session.NewMFAAuthentication(factor)
		if err != nil {
			t.Fatal(err)
		}
		spec, _ := issued.Session.Session.Bindings()
		record, err := session.NewSessionWithPasswordMFAAndCSRF(spec, metadata, issued.Session.Session.CSRFState())
		if primary == "oauth" {
			record, err = session.NewSessionWithOAuthMFAAndCSRF(spec, metadata, issued.Session.Session.CSRFState())
		}
		if err != nil {
			t.Fatal(err)
		}
		issued.Session.Session = record
		return mfa.OtpVerifyResult{Outcome: issued.Outcome, Session: issued.Session, CSRFToken: issued.CSRFToken}
	}
	for _, selected := range []string{"password", "oauth"} {
		for _, returned := range []string{"password", "oauth"} {
			t.Run(selected+"/"+returned, func(t *testing.T) {
				c, owner, _, body, device := otpHandlerFixture(t)
				owner.result = func(r mfa.OtpVerifyRequest) (mfa.OtpVerifyResult, error) {
					return issue(t, c, r, returned), nil
				}
				h, err := newOTPVerifyHandler(c, selected == "oauth", nil)
				if err != nil {
					t.Fatal(err)
				}
				r := otpRequest(c, body, device)
				if selected == "oauth" {
					r.Header.Set("X-MFA-Variant", "oauth")
				}
				w := httptest.NewRecorder()
				h.ServeHTTP(w, r)
				var out OTPVerifyResponse
				if json.Unmarshal(w.Body.Bytes(), &out) != nil {
					t.Fatal("completion response malformed")
				}
				if selected == returned {
					if w.Code != 200 || !out.SignedIn || w.Header().Get("Set-Cookie") == "" {
						t.Fatal("matching OTP provenance lost delivery", w.Code, w.Body.String())
					}
				} else if w.Code == 200 || out.SignedIn || w.Header().Get("Set-Cookie") != "" {
					t.Fatal("OTP completion substituted another primary's session", w.Code)
				}
			})
		}
	}
	c, _, _, _, _ := otpHandlerFixture(t)
	both := TOTPVerifyConfig{PasswordPrimary: true, OAuthPrimary: true, Network: c.Network, Rate: c.Rate, Origin: c.Origin, CallbackURL: c.CallbackURL, SessionCookie: c.SessionCookie, Device: c.Device, ActorID: c.ActorID, PolicyRevision: c.PolicyRevision, Audience: c.Audience, Now: c.Now, MaximumDuration: c.MaximumDuration}
	if _, err := newNativeCompletionHandler(both, nil, c.Service, nil); err == nil {
		t.Fatal("an OTP arm selected both password and OAuth provenance")
	}
	neither := both
	neither.PasswordPrimary, neither.OAuthPrimary = false, false
	if _, err := newNativeCompletionHandler(neither, nil, c.Service, nil); err == nil {
		t.Fatal("an OTP arm selected no primary provenance")
	}
}
