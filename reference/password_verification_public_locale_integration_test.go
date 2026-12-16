//go:build integration

package reference_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"

	passwordhttp "github.com/faustbrian/go-identity/http/password"
	"github.com/faustbrian/go-identity/i18n"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
)

// The documented required-Authorization rejection precedes session/device
// reads in http/password/verify.go. This witnesses public error presentation,
// not authenticated verification, saved preferences or proof issuance.
func TestReferencePostgresPasswordVerificationPublicLocaleHTTPS(t *testing.T) {
	for _, selected := range []bool{false, true} {
		name := "machine-only-default"
		if selected {
			name = "public-error-localization-selected"
		}
		t.Run(name, func(t *testing.T) {
			fixture := &referencePasswordVerificationPublicLocaleFixture{selected: selected}
			proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
				postgresBaseline: true, passwordVerificationPublicLocale: fixture,
			}, true)
			if !fixture.completed {
				t.Fatal("composed public verification error journey did not run")
			}
		})
	}
}

type referencePasswordVerificationPublicLocaleFixture struct {
	selected, completed bool
}

func (f *referencePasswordVerificationPublicLocaleFixture) configureStores(t *testing.T, c *reference.StoreConfiguration) {
	t.Helper()
	if c.HTTPPasswordVerification == nil {
		t.Fatal("public verification fixture requires the existing native password protection selection")
	}
	verification := *c.HTTPPasswordVerification
	verification.Transport = session.CredentialBearer
	verification.TrustedOrigins = nil
	c.HTTPPasswordVerification = &verification
}

func (f *referencePasswordVerificationPublicLocaleFixture) configure(t *testing.T, c *reference.ReferenceConfig) {
	t.Helper()
	if !f.selected {
		return
	}
	var english []i18n.Message
	for _, code := range []string{"invalid_request", "not_found", "method_not_allowed", "misdirected_request", "denied", "rate_limited", "unavailable"} {
		text := "Password verification error: " + code
		if code == "invalid_request" {
			text = "Invalid verification request."
		}
		english = append(english, i18n.Message{ID: i18n.MessageID("identity.password.verify." + code), Template: text})
	}
	en, err := i18n.NewCatalog("en", english)
	if err != nil {
		t.Fatal(err)
	}
	fi, err := i18n.NewCatalog("fi", []i18n.Message{{ID: "identity.password.verify.invalid_request", Template: "Virheellinen vahvistuspyyntö."}})
	if err != nil {
		t.Fatal(err)
	}
	c.PasswordVerificationLocalization = &passwordhttp.VerificationLocalizationConfig{DefaultLocale: "en", Catalogs: []i18n.Catalog{en, fi}}
}

func (f *referencePasswordVerificationPublicLocaleFixture) prove(t *testing.T, ctx context.Context, client *http.Client, base string) {
	t.Helper()
	consumer := *client
	consumer.Jar = nil
	for _, scenario := range []struct{ name, language, locale, message string }{
		{name: "default-language", locale: "en", message: "Invalid verification request."},
		{name: "requested-finnish", language: "fi-FI,en;q=0.5", locale: "fi", message: "Virheellinen vahvistuspyyntö."},
		{name: "unavailable-language-fallback", language: "de", locale: "en", message: "Invalid verification request."},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			request, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/v1/password/verify", strings.NewReader("{}"))
			if err != nil {
				t.Fatal(err)
			}
			request.Header.Set("Content-Type", "application/json")
			if scenario.language != "" {
				request.Header.Set("Accept-Language", scenario.language)
			}
			response, err := consumer.Do(request)
			if err != nil {
				t.Fatal("composed public verification HTTPS request", err)
			}
			payload, readErr := io.ReadAll(io.LimitReader(response.Body, 16385))
			closeErr := response.Body.Close()
			if readErr != nil || closeErr != nil || len(payload) > 16384 {
				t.Fatal("public verification response exceeded its bound or failed cleanup")
			}
			if response.TLS == nil || !response.TLS.HandshakeComplete || len(response.TLS.VerifiedChains) == 0 || response.Request.URL.Scheme != "https" || response.Request.URL.Path != "/v1/password/verify" {
				t.Fatal("public verification error did not use the composed verified HTTPS route")
			}
			var wire map[string]any
			if json.Unmarshal(payload, &wire) != nil || response.StatusCode != http.StatusBadRequest || wire["error"] != "invalid_request" || wire["verified"] != false || wire["commitOutcome"] != "none" {
				t.Fatal("public localization changed the required-input machine rejection", response.StatusCode)
			}
			if response.Header.Get("Content-Type") != "application/json" || response.Header.Get("Cache-Control") != "no-store" || response.Header.Get("X-Content-Type-Options") != "nosniff" || response.Header.Get("Retry-After") != "" {
				t.Fatal("public localization changed the required-input response policy")
			}
			for _, header := range []string{"Set-Cookie", "X-CSRF-Token", "X-MFA-Token", "Authorization", "X-Identity-Session-Bearer"} {
				if len(response.Header.Values(header)) != 0 {
					t.Fatal("public required-input error delivered credential custody", header)
				}
			}
			var variesByLanguage bool
			for _, value := range response.Header.Values("Vary") {
				for _, field := range strings.Split(value, ",") {
					variesByLanguage = variesByLanguage || strings.EqualFold(strings.TrimSpace(field), "Accept-Language")
				}
			}
			if f.selected {
				if wire["message"] != scenario.message || response.Header.Get("Content-Language") != scenario.locale || !variesByLanguage {
					t.Fatal("selected public error did not use header negotiation and configured fallback")
				}
				delete(wire, "message")
			} else if _, present := wire["message"]; present || len(response.Header.Values("Content-Language")) != 0 || variesByLanguage {
				t.Fatal("unselected public verification acquired localized error presentation")
			}
			if len(wire) != 3 {
				t.Fatal("public required-input error changed its closed machine envelope")
			}
		})
	}
	f.completed = true
}
