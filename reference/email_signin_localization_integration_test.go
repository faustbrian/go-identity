//go:build integration

package reference_test

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
	otphttp "github.com/faustbrian/go-identity/http/otp"
	"github.com/faustbrian/go-identity/i18n"
	"github.com/faustbrian/go-identity/reference"
)

const referenceFinnishOTPSigninUnavailable = "Kirjautuminen ei ole juuri nyt mahdollista."
const referenceFinnishOTPSigninDenied = "Kirjautuminen hylättiin."

func TestReferencePostgresLocalizedEmailOTPSigninHTTPS(t *testing.T) {
	for _, selected := range []bool{false, true} {
		name := "unselected"
		if selected {
			name = "selected"
		}
		t.Run(name, func(t *testing.T) {
			fixture := &referenceEmailOTPSigninLocalizationFixture{selected: selected}
			proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
				postgresBaseline: true, emailSignin: "browser", emailSigninLocalization: fixture,
			})
			if !fixture.wrongCodeProven || !fixture.successProven {
				t.Fatal("selected original OTP denial or fresh success was not exercised")
			}
		})
	}
}

type referenceEmailOTPSigninLocalizationFixture struct {
	selected                       bool
	wrongCodeProven, successProven bool
}

func (f *referenceEmailOTPSigninLocalizationFixture) configure(t *testing.T, config *reference.ReferenceConfig) {
	t.Helper()
	if !f.selected {
		return
	}
	var english []i18n.Message
	for _, code := range []string{"invalid_request", "denied", "origin_denied", "https_required", "not_found", "method_not_allowed", "misdirected_request", "rate_limited", "unavailable", "unknown", "in_progress"} {
		english = append(english, i18n.Message{ID: i18n.MessageID("identity.otp.signin." + code), Template: "Public OTP signin error: " + code})
	}
	en, err := i18n.NewCatalog("en", english)
	if err != nil {
		t.Fatal(err)
	}
	fi, err := i18n.NewCatalog("fi", []i18n.Message{{ID: "identity.otp.signin.unavailable", Template: referenceFinnishOTPSigninUnavailable}, {ID: "identity.otp.signin.denied", Template: referenceFinnishOTPSigninDenied}})
	if err != nil {
		t.Fatal(err)
	}
	config.EmailOTPSigninLocalization = &otphttp.SigninLocalizationConfig{DefaultLocale: "en", Catalogs: []i18n.Catalog{en, fi}}
}

func (f *referenceEmailOTPSigninLocalizationFixture) decorate(request *http.Request, path string) {
	if path == "/v1/otp/signin" {
		request.Header.Set("Accept-Language", "fi-FI,en;q=0.5")
	}
}

func (f *referenceEmailOTPSigninLocalizationFixture) assertWrongCode(t *testing.T, response *http.Response, payload []byte, sendCommand identity.CommandID) {
	t.Helper()
	var out otphttp.SigninResponse
	var wire map[string]any
	if json.Unmarshal(payload, &out) != nil || json.Unmarshal(payload, &wire) != nil {
		t.Fatal("native OTP denial is not a JSON response")
	}
	if response.StatusCode != http.StatusForbidden || out.SignedIn || out.Error != "denied" || out.CommitOutcome != "not_committed" || out.CommandID == "" || out.SessionID != "" || out.Recovery == nil || out.Recovery.SendCommandID != sendCommand || out.Recovery.Attempt.CommandID != out.CommandID {
		t.Fatal("localization changed the native wrong-code outcome or original recovery", response.StatusCode)
	}
	if len(response.Header.Values("Set-Cookie")) != 0 || response.Header.Get("X-CSRF-Token") != "" || response.Header.Get("Retry-After") != "" || response.Header.Get("Cache-Control") != "no-store" || response.Header.Get("X-Content-Type-Options") != "nosniff" {
		t.Fatal("localization changed native denial credential, retry or cache policy")
	}
	for _, field := range []string{"sessionID", "code", "destination", "credential", "csrfToken"} {
		if _, present := wire[field]; present {
			t.Fatal("native OTP denial disclosed credential or destination fields", field)
		}
	}
	message, present := wire["message"]
	if f.selected {
		if !present || message != referenceFinnishOTPSigninDenied || response.Header.Get("Content-Language") != "fi" || !referenceOTPSigninVariesByLanguage(response.Header) {
			t.Fatal("selected native OTP denial did not use the bounded Finnish preference")
		}
	} else if present || response.Header.Get("Content-Language") != "" || referenceOTPSigninVariesByLanguage(response.Header) {
		t.Fatal("unselected native OTP signin acquired localization")
	}
	f.wrongCodeProven = true
}

func (f *referenceEmailOTPSigninLocalizationFixture) assertFreshSuccess(t *testing.T, response *http.Response, payload []byte) {
	t.Helper()
	var out otphttp.SigninResponse
	var wire map[string]any
	if json.Unmarshal(payload, &out) != nil || json.Unmarshal(payload, &wire) != nil || response.StatusCode != http.StatusOK || !out.SignedIn || out.Error != "" || out.CommitOutcome != "committed" || out.SessionID == "" || out.Recovery == nil {
		t.Fatal("localization changed genuine original OTP success", response.StatusCode)
	}
	if len(response.Header.Values("Set-Cookie")) != 1 || response.Header.Get("X-CSRF-Token") == "" {
		t.Fatal("localization changed fresh OTP credential delivery")
	}
	if _, present := wire["message"]; present || response.Header.Get("Content-Language") != "" || referenceOTPSigninVariesByLanguage(response.Header) {
		t.Fatal("successful OTP signin acquired localized error metadata")
	}
	f.successProven = true
}

func referenceOTPSigninVariesByLanguage(header http.Header) bool {
	for _, value := range header.Values("Vary") {
		for _, field := range strings.Split(value, ",") {
			if strings.EqualFold(strings.TrimSpace(field), "Accept-Language") {
				return true
			}
		}
	}
	return false
}
