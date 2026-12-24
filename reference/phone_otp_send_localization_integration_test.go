//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"

	otphttp "github.com/faustbrian/go-identity/http/otp"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	"github.com/faustbrian/go-identity/i18n"
	"github.com/faustbrian/go-identity/reference"
	openapi "github.com/faustbrian/go-openapi/v2"
	"github.com/faustbrian/go-openapi/v2/parse"
	"github.com/faustbrian/go-openapi/v2/validate"
)

const referenceFinnishPhoneSendInvalid = "Pyyntöä ei voitu käsitellä."

func TestReferencePostgresPhoneOTPSendLocalizationHTTPS(t *testing.T) {
	for _, profile := range []struct {
		name, language string
		selected       bool
		locale         string
	}{
		{name: "selected Finnish", selected: true, language: "fi-FI,en;q=0.5", locale: "fi"},
		{name: "selected unsupported uses English", selected: true, language: "de", locale: "en"},
		{name: "unselected ignores Finnish", language: "fi-FI,en;q=0.5"},
	} {
		t.Run(profile.name, func(t *testing.T) {
			fixture := &referencePhoneOTPSendLocalizationFixture{selected: profile.selected, language: profile.language, locale: profile.locale}
			proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
				postgresBaseline: true, phoneEnrollment: true, phoneOTP: "browser", phoneOTPSendLocalization: fixture,
			}, true)
			if !fixture.configured || !fixture.proved {
				t.Fatal("phone Send rejection was not exercised after genuine verified-phone setup")
			}
		})
	}
}

// The existing fixture first registers/confirms the account and verifies the
// phone through its real SMS owner. This witness changes only public Send error
// rendering, not SMS content or native issuance. The separate
// TestReferencePostgresPhoneOTPSigninHTTPS retains the delivered-code journey.
type referencePhoneOTPSendLocalizationFixture struct {
	selected           bool
	language, locale   string
	configured, proved bool
}

// referenceOTPSendErrorCodes is every public OTP Send error code a selected
// localization catalog must cover (http/otp sendPublicErrorCodes).
var referenceOTPSendErrorCodes = []string{"invalid_request", "origin_denied", "https_required", "not_found", "method_not_allowed", "misdirected_request", "rate_limited", "unavailable", "conflict", "in_progress", "rejected", "denied"}

func (f *referencePhoneOTPSendLocalizationFixture) configure(t *testing.T, c *reference.StoreConfiguration) {
	t.Helper()
	if f.configured || c.PhoneOTPSignin == nil || c.HTTPPhoneOTPSignin == nil {
		t.Fatal("phone Send localization requires the genuine selected phone OTP graph")
	}
	if f.selected {
		var messages []i18n.Message
		for _, code := range referenceOTPSendErrorCodes {
			messages = append(messages, i18n.Message{ID: i18n.MessageID("identity.otp.send." + code), Template: "Public phone Send error: " + code})
		}
		en, err := i18n.NewCatalog("en", messages)
		if err != nil {
			t.Fatal(err)
		}
		fi, err := i18n.NewCatalog("fi", []i18n.Message{{ID: "identity.otp.send.invalid_request", Template: referenceFinnishPhoneSendInvalid}})
		if err != nil {
			t.Fatal(err)
		}
		c.HTTPPhoneOTPSignin.SendLocalization = &otphttp.SendLocalizationConfig{DefaultLocale: "en", Catalogs: []i18n.Catalog{en, fi}}
	}
	f.configured = true
}

func (f *referencePhoneOTPSendLocalizationFixture) prove(t *testing.T, ctx context.Context, stores liveStores, client *http.Client, base, origin string, document []byte) {
	t.Helper()
	if !f.configured || f.proved || !strings.HasPrefix(base, "https://") {
		t.Fatal("phone Send localization witness requires its configured genuine HTTPS graph")
	}
	anonymous := *client
	anonymous.Jar = nil
	invoke := func(path string, body any, cookies []*http.Cookie, language string) (*http.Response, []byte) {
		t.Helper()
		payload, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		r, err := http.NewRequestWithContext(ctx, http.MethodPost, base+path, bytes.NewReader(payload))
		if err != nil {
			t.Fatal(err)
		}
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Origin", origin)
		if language != "" {
			r.Header.Set("Accept-Language", language)
		}
		for _, cookie := range cookies {
			if cookie.Name == "__Host-session" {
				t.Fatal("public phone Send acquired an authenticated cookie")
			}
			r.AddCookie(cookie)
		}
		response, err := anonymous.Do(r)
		if err != nil {
			t.Fatal("phone Send localization HTTPS request", err)
		}
		wire, readErr := io.ReadAll(io.LimitReader(response.Body, 16385))
		closeErr := response.Body.Close()
		if readErr != nil || closeErr != nil || len(wire) > 16384 || response.Header.Get("Cache-Control") != "no-store" {
			t.Fatal("phone Send response bound, cache policy or cleanup changed")
		}
		return response, wire
	}
	response, wire := invoke("/v1/session/preauth-issue", map[string]any{"method": "phone-otp", "identifier": "+12025550123", "remember": false}, nil, "")
	var flow sessionhttp.PreAuthResponse
	if response.StatusCode != http.StatusOK || json.Unmarshal(wire, &flow) != nil || !flow.Issued || len(response.Cookies()) != 2 {
		t.Fatal("genuine original phone OTP flow was not issued", response.StatusCode)
	}
	browser := response.Cookies()
	counts := func() [3]int {
		t.Helper()
		var result [3]int
		if err := stores.pool.Raw().QueryRow(ctx, `SELECT (SELECT count(*) FROM otp_store.challenges),(SELECT count(*) FROM identity.delivery_intents),(SELECT count(*) FROM session_store.session_issuances)`).Scan(&result[0], &result[1], &result[2]); err != nil {
			t.Fatal("phone Send effect counts unavailable", err)
		}
		return result
	}
	before := counts()
	// The public contract requires one Idempotency-Key. Omit only that header;
	// retain genuine original flow/device custody and the verified target. This
	// documented transport rejection must not enter native issuance or delivery.
	response, wire = invoke("/v1/phone/send-signin", map[string]any{"flowID": flow.FlowID, "number": "+12025550123"}, browser, f.language)
	var out otphttp.SendResponse
	var projection map[string]any
	if response.StatusCode != http.StatusBadRequest || json.Unmarshal(wire, &out) != nil || json.Unmarshal(wire, &projection) != nil || out != (otphttp.SendResponse{CommitOutcome: "none", Error: "invalid_request"}) || counts() != before {
		t.Fatal("localized phone Send rejection changed status, machine envelope or native effects", response.StatusCode)
	}
	if len(response.Header.Values("Set-Cookie")) != 0 || response.Header.Get("X-CSRF-Token") != "" || response.Header.Get("Retry-After") != "" || response.Header.Get("X-Content-Type-Options") != "nosniff" {
		t.Fatal("phone Send rejection changed credential, retry or content policy")
	}
	if f.selected {
		message := "Public phone Send error: invalid_request"
		if f.locale == "fi" {
			message = referenceFinnishPhoneSendInvalid
		}
		if len(projection) != 4 || projection["message"] != message || response.Header.Get("Content-Language") != f.locale || !referenceOTPSigninVariesByLanguage(response.Header) {
			t.Fatal("selected phone Send error lost Finnish or configured fallback")
		}
	} else if len(projection) != 3 || projection["message"] != nil || response.Header.Get("Content-Language") != "" || referenceOTPSigninVariesByLanguage(response.Header) {
		t.Fatal("default phone Send gained localization")
	}
	for _, sensitive := range []string{"+12025550123", string(flow.FlowID)} {
		if bytes.Contains(wire, []byte(sensitive)) {
			t.Fatal("phone Send rejection disclosed target or original flow")
		}
	}
	for _, cookie := range browser {
		if cookie.Value != "" && bytes.Contains(wire, []byte(cookie.Value)) {
			t.Fatal("phone Send rejection disclosed original browser custody")
		}
	}
	parsed, err := openapi.ParseJSON(ctx, bytes.NewReader(document), parse.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	node := parsed.Raw()
	for _, key := range []string{"paths", "/v1/phone/send-signin", "post", "responses", "400", "content", "application/json", "schema"} {
		var ok bool
		node, ok = node.Lookup(key)
		if !ok {
			t.Fatal("composed phone Send response schema missing", key)
		}
	}
	instance, err := parse.JSON(ctx, bytes.NewReader(wire), parse.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	report, err := validate.SchemaInstance(ctx, parsed, node, instance, validate.InstanceOptions{Direction: validate.DirectionResponse})
	if err != nil || !report.Valid() {
		t.Fatal("actual phone Send rejection violates composed OpenAPI", err)
	}
	f.proved = true
}
