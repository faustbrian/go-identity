//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"testing"

	otphttp "github.com/faustbrian/go-identity/http/otp"
	"github.com/faustbrian/go-identity/i18n"
	"github.com/faustbrian/go-identity/reference"
	openapi "github.com/faustbrian/go-openapi/v2"
	"github.com/faustbrian/go-openapi/v2/parse"
	"github.com/faustbrian/go-openapi/v2/validate"
)

func TestReferencePostgresPhoneOTPSigninLocalizationHTTPS(t *testing.T) {
	for _, profile := range []struct {
		name, language, locale string
		selected, send         bool
	}{
		{name: "bare ignores Finnish", language: "fi-FI,en;q=0.5"},
		{name: "completion Finnish", selected: true, language: "fi-FI,en;q=0.5", locale: "fi"},
		{name: "completion unsupported falls back", selected: true, language: "de", locale: "en"},
		{name: "Send and completion coexist", selected: true, send: true, language: "fi-FI,en;q=0.5", locale: "fi"},
	} {
		t.Run(profile.name, func(t *testing.T) {
			fixture := &referencePhoneOTPSigninLocalizationFixture{selected: profile.selected, send: profile.send, language: profile.language, locale: profile.locale}
			proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, phoneEnrollment: true, phoneOTP: "browser", phoneOTPSigninLocalization: fixture}, true)
			if !fixture.configured || !fixture.wrongCodeProven || !fixture.successProven || !fixture.recoveryProven || !fixture.sendProven {
				t.Fatal("phone localization did not exercise original Send, counted denial, usable fresh session and code-free history")
			}
		})
	}
}

// Reuse genuine registration, email confirmation, SMS phone enrollment and
// delivered-code login. The fixture changes only advisory language headers and
// selected catalogs; the existing witness still proves native debit, session
// issuance, session read, CSRF logout and historical-read nonmutation.
type referencePhoneOTPSigninLocalizationFixture struct {
	selected, send                                                         bool
	language, locale                                                       string
	document                                                               []byte
	configured, wrongCodeProven, successProven, recoveryProven, sendProven bool
}

func (f *referencePhoneOTPSigninLocalizationFixture) configure(t *testing.T, c *reference.StoreConfiguration) {
	t.Helper()
	if f.configured || c.PhoneOTPSignin == nil || c.HTTPPhoneOTPSignin == nil {
		t.Fatal("phone completion localization requires the genuine selected SMS graph")
	}
	if f.send {
		fixture := &referencePhoneOTPSendLocalizationFixture{selected: true}
		fixture.configure(t, c)
	}
	if f.selected {
		var english []i18n.Message
		for _, code := range []string{"invalid_request", "denied", "origin_denied", "https_required", "not_found", "method_not_allowed", "misdirected_request", "rate_limited", "unavailable", "unknown", "in_progress"} {
			english = append(english, i18n.Message{ID: i18n.MessageID("identity.otp.signin." + code), Template: "Public phone signin error: " + code})
		}
		en, err := i18n.NewCatalog("en", english)
		if err != nil {
			t.Fatal(err)
		}
		fi, err := i18n.NewCatalog("fi", []i18n.Message{{ID: "identity.otp.signin.unavailable", Template: referenceFinnishOTPSigninUnavailable}})
		if err != nil {
			t.Fatal(err)
		}
		c.HTTPPhoneOTPSignin.SigninLocalization = &otphttp.SigninLocalizationConfig{DefaultLocale: "en", Catalogs: []i18n.Catalog{en, fi}}
	}
	f.configured = true
}

func (f *referencePhoneOTPSigninLocalizationFixture) decorate(r *http.Request, path string) {
	if path == "/v1/phone/signin" || path == "/v1/phone/send-signin" || path == "/v1/phone/signin/recover" {
		r.Header.Set("Accept-Language", f.language)
	}
}

func (f *referencePhoneOTPSigninLocalizationFixture) observe(t *testing.T, ctx context.Context, path string, response *http.Response, payload []byte) {
	t.Helper()
	if path != "/v1/phone/signin" && path != "/v1/phone/send-signin" && path != "/v1/phone/signin/recover" {
		return
	}
	if response.Header.Get("Content-Type") != "application/json" {
		if response.Header.Get("Content-Language") != "" {
			t.Fatal("shared router denial acquired localization")
		}
		return
	}
	var wire map[string]any
	if json.Unmarshal(payload, &wire) != nil {
		t.Fatal("phone response was not a public JSON envelope")
	}
	var message, locale string
	if path == "/v1/phone/signin" && response.StatusCode >= http.StatusBadRequest && f.selected {
		code, ok := wire["error"].(string)
		if !ok {
			t.Fatal("localized phone denial lost machine code")
		}
		message, locale = "Public phone signin error: "+code, "en"
		if code == "unavailable" && f.locale == "fi" {
			message, locale = referenceFinnishOTPSigninUnavailable, "fi"
		}
	}
	if path == "/v1/phone/send-signin" && response.StatusCode >= http.StatusBadRequest && f.send {
		code, ok := wire["error"].(string)
		if !ok {
			t.Fatal("localized Send denial lost machine code")
		}
		message, locale = "Public phone Send error: "+code, "en"
		if code == "invalid_request" {
			message, locale = referenceFinnishPhoneSendInvalid, "fi"
		}
	}
	if message != "" {
		if wire["message"] != message || response.Header.Get("Content-Language") != locale || !referenceOTPSigninVariesByLanguage(response.Header) {
			t.Fatal("composed phone selection lost independent translation or fallback", path)
		}
	} else if wire["message"] != nil || response.Header.Get("Content-Language") != "" || referenceOTPSigninVariesByLanguage(response.Header) {
		t.Fatal("bare, successful or historical phone operation gained localization", path)
	}
	if response.StatusCode >= http.StatusBadRequest && (len(response.Header.Values("Set-Cookie")) != 0 || response.Header.Get("X-CSRF-Token") != "") {
		t.Fatal("localized phone denial delivered credentials")
	}
	if path == "/v1/phone/signin" && wire["commitOutcome"] == "not_committed" {
		var out otphttp.SigninResponse
		if json.Unmarshal(payload, &out) != nil || response.StatusCode != http.StatusForbidden || out.SignedIn || out.Error != "denied" || out.CommandID == "" || out.Recovery == nil || out.Recovery.Attempt.CommandID != out.CommandID || out.SessionID != "" {
			t.Fatal("localization changed native wrong-code outcome or recovery")
		}
		f.wrongCodeProven = true
	}
	if path == "/v1/phone/signin" && response.StatusCode == http.StatusOK {
		if wire["signedIn"] != true || len(response.Cookies()) != 1 || response.Header.Get("X-CSRF-Token") == "" {
			t.Fatal("localized selection lost fresh phone credential custody")
		}
		f.successProven = true
	}
	if path == "/v1/phone/signin/recover" && response.StatusCode == http.StatusOK {
		f.recoveryProven = true
	}
	if path == "/v1/phone/send-signin" && response.StatusCode == http.StatusServiceUnavailable {
		f.sendProven = true
	}
	parsed, err := openapi.ParseJSON(ctx, bytes.NewReader(f.document), parse.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	node := parsed.Raw()
	for _, key := range []string{"paths", path, "post", "responses", strconv.Itoa(response.StatusCode), "content", "application/json", "schema"} {
		var ok bool
		node, ok = node.Lookup(key)
		if !ok {
			t.Fatal("composed phone response schema missing", path, key)
		}
	}
	instance, err := parse.JSON(ctx, bytes.NewReader(payload), parse.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	report, err := validate.SchemaInstance(ctx, parsed, node, instance, validate.InstanceOptions{Direction: validate.DirectionResponse})
	if err != nil || !report.Valid() {
		t.Fatal("actual phone response violates selected OpenAPI", path, err)
	}
}
