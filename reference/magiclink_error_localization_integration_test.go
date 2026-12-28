//go:build integration

package reference_test

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	magichttp "github.com/faustbrian/go-identity/http/magiclink"
	"github.com/faustbrian/go-identity/i18n"
	"github.com/faustbrian/go-identity/reference"
)

// Reuses the existing delivery-locale conflict, superseded link, fresh consume
// and replay journey. It adds no requests or alternative authentication owner.
func TestReferencePostgresMagicLinkPublicErrorLocaleHTTPS(t *testing.T) {
	for _, profile := range []struct {
		name                             string
		request, consume, excludeConsume bool
	}{
		{name: "machine-only"},
		{name: "request-only", request: true},
		{name: "consume-only", consume: true},
		{name: "both", request: true, consume: true},
		{name: "consume-language-excluded", request: true, consume: true, excludeConsume: true},
	} {
		t.Run(profile.name, func(t *testing.T) {
			fixture := &referenceMagicLinkErrorLocaleFixture{
				request: profile.request, consume: profile.consume, excludeConsume: profile.excludeConsume,
			}
			delivery := &referenceMagicLinkLocaleJourney{
				requested: "en", subject: "Sign-in link", bodyPrefix: "Sign in: ",
				messages: make(chan referenceSignupDeliveryMessage, 4),
			}
			proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
				postgresBaseline: true, magicLinkLocale: delivery, magicLinkErrorLocale: fixture,
			}, false, true)
			if fixture.neutralRequests < 3 || !fixture.requestConflict || fixture.flowDenials != 5 || fixture.budgetRefusals != 1 || !fixture.superseded || !fixture.freshConsume || !fixture.consumeReplay {
				t.Fatal("original Magic-Link journey did not prove every selected public outcome")
			}
		})
	}
}

type referenceMagicLinkErrorLocaleContextKey struct{}

type referenceMagicLinkErrorLocaleFixture struct {
	requireNativeDenial                                      bool
	nativeDenials                                            int
	request, consume, excludeConsume                         bool
	neutralRequests                                          int
	requestConflict, superseded, freshConsume, consumeReplay bool
	flowDenials, budgetRefusals                              int
}

func referenceMagicLinkErrorLocale(ctx context.Context) *referenceMagicLinkErrorLocaleFixture {
	fixture, _ := ctx.Value(referenceMagicLinkErrorLocaleContextKey{}).(*referenceMagicLinkErrorLocaleFixture)
	return fixture
}

func (f *referenceMagicLinkErrorLocaleFixture) configure(t *testing.T, config *reference.ReferenceConfig) {
	t.Helper()
	requestCodes := []string{"invalid_request", "origin_denied", "https_required", "not_found", "method_not_allowed", "misdirected_request", "rate_limited", "denied", "unavailable", "conflict", "in_progress"}
	consumeCodes := append(append([]string(nil), requestCodes...), "replay", "superseded", "expired", "unknown")
	catalogs := func(operation string, codes []string) []i18n.Catalog {
		t.Helper()
		var english []i18n.Message
		for _, code := range codes {
			english = append(english, i18n.Message{ID: i18n.MessageID("identity.magic-link." + operation + "." + code), Template: "Public Magic-Link " + operation + " error: " + code})
		}
		en, err := i18n.NewCatalog("en", english)
		if err != nil {
			t.Fatal(err)
		}
		var finnish []i18n.Message
		if operation == "request" {
			finnish = []i18n.Message{{ID: "identity.magic-link.request.conflict", Template: "Pyyntö on ristiriidassa aiemman pyynnön kanssa."}}
		} else {
			finnish = []i18n.Message{
				{ID: "identity.magic-link.consume.superseded", Template: "Linkki on korvattu uudella linkillä."},
				{ID: "identity.magic-link.consume.replay", Template: "Linkki on jo käytetty."},
			}
		}
		fi, err := i18n.NewCatalog("fi", finnish)
		if err != nil {
			t.Fatal(err)
		}
		return []i18n.Catalog{en, fi}
	}
	// These typed selections intentionally expose the missing Reference API.
	// Do not substitute a private router or inject replacement native services.
	if f.request {
		config.MagicLinkRequestLocalization = &magichttp.RequestLocalizationConfig{DefaultLocale: "en", Catalogs: catalogs("request", requestCodes)}
	}
	if f.consume {
		config.MagicLinkConsumeLocalization = &magichttp.ConsumeLocalizationConfig{DefaultLocale: "en", Catalogs: catalogs("consume", consumeCodes)}
	}
}

func (f *referenceMagicLinkErrorLocaleFixture) decorate(request *http.Request, path string) {
	if path != "/v1/magic-link/consume" {
		return // Keep the existing request-delivery language and conflict intact.
	}
	language := "fi-FI,en;q=0.5"
	if f.excludeConsume {
		language = "*;q=0"
	}
	request.Header.Set("Accept-Language", language)
}

func referenceMagicLinkErrorVariesByLanguage(header http.Header) bool {
	for _, value := range header.Values("Vary") {
		for _, field := range strings.Split(value, ",") {
			if strings.EqualFold(strings.TrimSpace(field), "Accept-Language") {
				return true
			}
		}
	}
	return false
}

func (f *referenceMagicLinkErrorLocaleFixture) observe(t *testing.T, response *http.Response, payload []byte, path string) {
	t.Helper()
	if path != "/v1/magic-link/request" && path != "/v1/magic-link/consume" {
		return
	}
	if response == nil || response.TLS == nil || !response.TLS.HandshakeComplete || len(response.TLS.VerifiedChains) == 0 || response.Request == nil || response.Request.URL == nil || response.Request.URL.Scheme != "https" || response.Request.URL.Hostname() != "127.0.0.1" || response.Request.URL.Path != path || response.Request.Method != http.MethodPost {
		t.Fatal("Magic-Link public outcome was not obtained through verified loopback HTTPS")
	}
	if response.Header.Get("Cache-Control") != "no-store" || response.Header.Get("X-Content-Type-Options") != "nosniff" {
		t.Fatal("Magic-Link localization changed native response protection")
	}
	var wire map[string]json.RawMessage
	if json.Unmarshal(payload, &wire) != nil {
		t.Fatal("Magic-Link public response is not bounded JSON")
	}
	var code string
	if value, present := wire["error"]; present && json.Unmarshal(value, &code) != nil {
		t.Fatal("Magic-Link machine code is not a string")
	}
	var assertLanguage func(selected bool, text, selectedLanguage string)
	assertText := func(selected bool, text string) {
		t.Helper()
		assertLanguage(selected, text, "fi")
	}
	assertLanguage = func(selected bool, text, selectedLanguage string) {
		t.Helper()
		value, present := wire["message"]
		var message string
		if present && json.Unmarshal(value, &message) != nil {
			t.Fatal("Magic-Link public message is not a string")
		}
		language := ""
		if text != "" {
			language = selectedLanguage
		}
		if present != (text != "") || message != text || response.Header.Get("Content-Language") != language || referenceMagicLinkErrorVariesByLanguage(response.Header) != selected {
			t.Fatal("Magic-Link error did not preserve its selected language or machine-only fallback")
		}
	}
	if code == "" {
		assertText(false, "")
		if path == "/v1/magic-link/request" {
			var out magichttp.RequestResponse
			if json.Unmarshal(payload, &out) != nil || response.StatusCode != http.StatusOK || !out.Accepted || out.CommitOutcome != "committed" || out.CommandID == "" || len(wire) != 3 || len(response.Cookies()) != 0 || response.Header.Get("X-CSRF-Token") != "" {
				t.Fatal("error localization changed the neutral native request acknowledgement")
			}
			f.neutralRequests++
		} else {
			var out magichttp.ConsumeResponse
			if json.Unmarshal(payload, &out) != nil || response.StatusCode != http.StatusOK || !out.SignedIn || out.CommitOutcome != "committed" || out.CommandID == "" || out.SessionID == "" || len(wire) != 4 || len(response.Cookies()) != 1 || response.Header.Get("X-CSRF-Token") == "" {
				t.Fatal("error localization changed fresh native authentication")
			}
			f.freshConsume = true
		}
		return
	}
	for _, field := range []string{"token", "email", "sessionID", "csrfToken", "challengeID", "credential"} {
		if _, present := wire[field]; present {
			t.Fatal("Magic-Link error disclosed a credential, identity or challenge field")
		}
	}
	if len(response.Cookies()) != 0 || response.Header.Get("X-CSRF-Token") != "" || response.Header.Get("X-MFA-Token") != "" {
		t.Fatal("Magic-Link error changed native credential custody")
	}
	// Only the journey's destination-budget spending requests, which name an
	// unknown browser flow, may be refused here: five definite flow denials,
	// then the transport budget. Every other request error is the language
	// conflict and keeps its exact native outcome.
	if path == "/v1/magic-link/request" && strings.HasPrefix(response.Request.Header.Get("Idempotency-Key"), "reference-magic-spend-") {
		var out magichttp.RequestResponse
		if json.Unmarshal(payload, &out) != nil || out.Accepted {
			t.Fatal("unknown-flow request was accepted")
		}
		text := ""
		switch {
		case f.flowDenials < 5:
			if response.StatusCode != http.StatusForbidden || code != "denied" || out.CommitOutcome != "none" || out.CommandID == "" || response.Header.Get("Retry-After") != "" {
				t.Fatal("unknown-flow request was not a definite non-committing denial", response.StatusCode, code, out.CommitOutcome)
			}
			f.flowDenials++
		default:
			if response.StatusCode != http.StatusTooManyRequests || code != "rate_limited" || out.CommandID != "" || response.Header.Get("Retry-After") == "" || f.budgetRefusals != 0 {
				t.Fatal("spent destination budget was not one transport refusal", response.StatusCode, code)
			}
			f.budgetRefusals++
		}
		if f.request {
			text = "Public Magic-Link request error: " + code
		}
		assertLanguage(f.request, text, "en")
		return
	}
	if response.Header.Get("Retry-After") != "" {
		t.Fatal("Magic-Link conflict or replay changed native retry custody")
	}
	if path == "/v1/magic-link/request" {
		var out magichttp.RequestResponse
		if json.Unmarshal(payload, &out) != nil || response.StatusCode != http.StatusConflict || code != "conflict" || out.Accepted || out.CommitOutcome != "conflict" || out.CommandID == "" {
			t.Fatal("request language conflict lost its native machine outcome", response.StatusCode, code, out.CommitOutcome)
		}
		text := ""
		if f.request {
			text = "Pyyntö on ristiriidassa aiemman pyynnön kanssa."
		}
		assertText(f.request, text)
		f.requestConflict = true
		return
	}
	// The existing foreign-browser probe retains its original custody assertions.
	// The native-denial profile also requires its closed HTTP classification.
	if code != "superseded" && code != "replay" {
		if f.requireNativeDenial {
			if response.StatusCode != http.StatusForbidden || code != "denied" {
				t.Fatal("native browser denial was reported as an outage", response.StatusCode, code)
			}
			f.nativeDenials++
		}
		return
	}
	var out magichttp.ConsumeResponse
	if json.Unmarshal(payload, &out) != nil || response.StatusCode != http.StatusConflict || out.SignedIn || out.ChallengeRequired {
		t.Fatal("consume localization changed supersession or replay classification")
	}
	text := ""
	if f.consume && !f.excludeConsume {
		text = "Linkki on korvattu uudella linkillä."
		if code == "replay" {
			text = "Linkki on jo käytetty."
		}
	}
	assertText(f.consume, text)
	if code == "superseded" {
		f.superseded = true
	} else {
		if out.CommitOutcome != "committed" || out.CommandID == "" {
			t.Fatal("consume replay lost the original known commitment")
		}
		f.consumeReplay = true
	}
}
