//go:build integration

package reference_test

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	passwordhttp "github.com/faustbrian/go-identity/http/password"
	"github.com/faustbrian/go-identity/i18n"
)

const referenceFinnishSignupConflict = "Rekisteröityminen on ristiriidassa aiemman pyynnön kanssa."

func TestReferencePostgresLocalizedPasswordSignup(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, passwordSignupLocalization: true})
}

func referencePasswordSignupLocalization(t *testing.T) *passwordhttp.SignupLocalizationConfig {
	t.Helper()
	var english []i18n.Message
	for _, message := range []struct {
		code string
		text string
	}{
		{"invalid_request", "Invalid request."},
		{"origin_denied", "Request origin denied."},
		{"https_required", "A secure connection is required."},
		{"not_found", "Not found."},
		{"method_not_allowed", "Method not allowed."},
		{"misdirected_request", "Misdirected request."},
		{"rate_limited", "Too many requests."},
		{"rate_limiter_unavailable", "Signup is temporarily unavailable."},
		{"denied", "Signup denied."},
		{"unavailable", "Signup is temporarily unavailable."},
		{"conflict", "Signup conflicts with an existing request."},
		{"in_progress", "Signup is already in progress."},
		{"rejected", "Signup was not accepted."},
		{"password_breached", "This password has appeared in a data breach. Choose a different password."},
	} {
		english = append(english, i18n.Message{ID: i18n.MessageID("identity.password.signup." + message.code), Template: message.text})
	}
	en, err := i18n.NewCatalog("en", english)
	if err != nil {
		t.Fatal(err)
	}
	fi, err := i18n.NewCatalog("fi", []i18n.Message{{ID: "identity.password.signup.conflict", Template: referenceFinnishSignupConflict}})
	if err != nil {
		t.Fatal(err)
	}
	return &passwordhttp.SignupLocalizationConfig{DefaultLocale: "en", Catalogs: []i18n.Catalog{en, fi}}
}

func assertReferenceLocalizedPasswordSignupConflict(t *testing.T, response *http.Response, body []byte) {
	t.Helper()
	var out map[string]any
	if err := json.Unmarshal(body, &out); err != nil {
		t.Fatal("localized native signup conflict is not JSON", err)
	}
	if response.StatusCode != http.StatusConflict || out["error"] != "conflict" || out["verificationRequired"] != false || out["commitOutcome"] != "unknown" || out["replayed"] != false {
		t.Fatal("localization changed native keyed signup conflict or commit classification", response.StatusCode)
	}
	if out["message"] != referenceFinnishSignupConflict || response.Header.Get("Content-Language") != "fi" {
		t.Fatal("native keyed signup conflict did not use the selected Finnish translation")
	}
	if !referenceSignupVariesByLanguage(response) {
		t.Fatal("localized native signup conflict omitted Accept-Language from Vary")
	}
	if len(out) != 5 {
		t.Fatal("native keyed signup conflict exposed command recovery, identity or credential fields")
	}
	assertReferencePasswordSignupCredentialFree(t, response)
}

func assertReferenceUnlocalizedPasswordSignupSuccess(t *testing.T, response *http.Response, body []byte) {
	t.Helper()
	var out map[string]any
	if err := json.Unmarshal(body, &out); err != nil {
		t.Fatal("native password signup acknowledgement is not JSON", err)
	}
	commandID, _ := out["commandID"].(string)
	recovery, _ := out["recovery"].(map[string]any)
	_, hasReplayClassification := out["replayed"].(bool)
	if response.StatusCode != http.StatusOK || out["verificationRequired"] != true || out["commitOutcome"] != "committed" || commandID == "" || !hasReplayClassification || recovery == nil || recovery["commandID"] != commandID {
		t.Fatal("localization changed native enumeration-neutral signup acknowledgement", response.StatusCode)
	}
	if len(out) != 5 || len(recovery) != 5 {
		t.Fatal("native signup acknowledgement exposed localized errors, identity or credential fields")
	}
	for _, field := range []string{"tenantID", "flowID", "actorID"} {
		if value, _ := recovery[field].(string); value == "" {
			t.Fatal("native signup acknowledgement lost original recovery correlation", field)
		}
	}
	if _, exists := recovery["actorKind"]; !exists {
		t.Fatal("native signup acknowledgement lost original actor kind")
	}
	if len(response.Header.Values("Content-Language")) != 0 || referenceSignupVariesByLanguage(response) {
		t.Fatal("successful native signup acquired localized language metadata")
	}
	assertReferencePasswordSignupCredentialFree(t, response)
}

func assertReferencePasswordSignupCredentialFree(t *testing.T, response *http.Response) {
	t.Helper()
	if len(response.Header.Values("Set-Cookie")) != 0 || response.Header.Get("X-CSRF-Token") != "" || response.Header.Get("X-MFA-Token") != "" {
		t.Fatal("native signup delivered authentication credentials")
	}
	if response.Header.Get("Cache-Control") != "no-store" || response.Header.Get("Retry-After") != "" {
		t.Fatal("localization changed native signup cache or retry policy")
	}
}

func referenceSignupVariesByLanguage(response *http.Response) bool {
	for _, value := range response.Header.Values("Vary") {
		for _, field := range strings.Split(value, ",") {
			if strings.EqualFold(strings.TrimSpace(field), "Accept-Language") {
				return true
			}
		}
	}
	return false
}
