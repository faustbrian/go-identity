package magiclinkhttp_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	magiclinkhttp "github.com/faustbrian/go-identity/http/magiclink"
	"github.com/faustbrian/go-identity/i18n"
)

// Request error text is separate from RequestConfig.DeliveryLocale, whose
// documented contract selects native email templates without changing JSON.
func requestErrorLocalization(t *testing.T) magiclinkhttp.RequestLocalizationConfig {
	t.Helper()
	config := magiclinkhttp.RequestLocalizationConfig{DefaultLocale: "en"}
	for _, locale := range []string{"en", "fi"} {
		var messages []i18n.Message
		for _, code := range []string{"invalid_request", "origin_denied", "https_required", "not_found", "method_not_allowed", "misdirected_request", "rate_limited", "denied", "unavailable", "conflict", "in_progress", "unknown"} {
			text := "The request could not be completed: " + code
			if locale == "fi" {
				text = "Pyyntöä ei voitu käsitellä: " + code
			}
			messages = append(messages, i18n.Message{ID: i18n.MessageID("identity.magic-link.request." + code), Template: text})
		}
		catalog, err := i18n.NewCatalog(locale, messages)
		if err != nil {
			t.Fatal(err)
		}
		config.Catalogs = append(config.Catalogs, catalog)
	}
	return config
}

func requestErrorDocument(t *testing.T, out *httptest.ResponseRecorder) map[string]json.RawMessage {
	t.Helper()
	var document map[string]json.RawMessage
	if err := json.Unmarshal(out.Body.Bytes(), &document); err != nil {
		t.Fatal("request response is not JSON", err)
	}
	return document
}

func assertRequestErrorCustody(t *testing.T, out *httptest.ResponseRecorder) {
	t.Helper()
	for _, header := range []string{"Set-Cookie", "X-CSRF-Token", "X-MFA-Token", "Authorization", "Location", "Trailer"} {
		if len(out.Header().Values(header)) != 0 {
			t.Fatalf("error localization acquired forbidden response custody: %s", header)
		}
	}
	if out.Header().Get("Cache-Control") != "no-store" || out.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatal("request response protection changed")
	}
	for _, private := range []string{"Person@", "person@example.test", "private native diagnostic", "Original-Custody_001", "preAuthID", "cookie", "sessionID", "token", "recipientEligible"} {
		if strings.Contains(out.Body.String(), private) {
			t.Fatal("localized public response disclosed private request or workflow data")
		}
	}
}

func TestRequestErrorLocalizationNegotiatesSupportedHeaderOnly(t *testing.T) {
	for _, tc := range []struct {
		name      string
		languages []string
		locale    string
	}{
		{"supported regional header", []string{"fi-FI,en;q=0.5"}, "fi"},
		{"missing header ignores locale cookie", nil, "en"},
		{"unsupported header", []string{"de"}, "en"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// A committed result beside an error is the outage 503; an unknown
			// outcome would be the pending 202.
			c, service := fixture(t)
			service.failure = errors.New("private native diagnostic")
			config := requestErrorLocalization(t)
			c.Localization = &config
			h, err := magiclinkhttp.NewRequestHandler(c)
			if err != nil {
				t.Fatal(err)
			}
			r := request(body)
			r.AddCookie(&http.Cookie{Name: "locale", Value: "fi"})
			for _, language := range tc.languages {
				r.Header.Add("Accept-Language", language)
			}
			out := httptest.NewRecorder()
			h.ServeHTTP(out, r)
			document := requestErrorDocument(t, out)
			want := "The request could not be completed: unavailable"
			if tc.locale == "fi" {
				want = "Pyyntöä ei voitu käsitellä: unavailable"
			}
			var message string
			if json.Unmarshal(document["message"], &message) != nil || message != want || out.Header().Get("Content-Language") != tc.locale || !slices.Contains(out.Header().Values("Vary"), "Accept-Language") {
				t.Fatal("supported public error text was not selected independently from delivery")
			}
			if out.Code != http.StatusServiceUnavailable || string(document["error"]) != `"unavailable"` || string(document["commitOutcome"]) != `"committed"` || string(document["commandID"]) != `"AQEBAQEBAQEBAQEBAQEBAQ"` || service.calls != 1 || service.reads != 1 || len(service.last.DeliveryLocales) != 0 {
				t.Fatal("localized message changed native identity, attempt custody or template selection")
			}
			assertRequestErrorCustody(t, out)
		})
	}
}

func TestRequestErrorLocalizationPreservesEveryMachineEnvelope(t *testing.T) {
	for _, tc := range []struct {
		name    string
		status  int
		code    string
		outcome string
		native  bool
	}{
		{"input", 400, "invalid_request", "none", false},
		{"origin", 403, "origin_denied", "none", false},
		{"https", 403, "https_required", "none", false},
		{"path", 404, "not_found", "none", false},
		{"method", 405, "method_not_allowed", "none", false},
		{"host", 421, "misdirected_request", "none", false},
		{"rate limited", 429, "rate_limited", "none", false},
		{"rate outage", 503, "unavailable", "none", false},
		{"native denial", 403, "denied", "not_committed", true},
		{"conflict", 409, "conflict", "conflict", true},
		{"in progress", http.StatusAccepted, "in_progress", "in_progress", true},
		{"unknown", http.StatusAccepted, "unknown", "unknown", true},
		{"committed error", 503, "unavailable", "committed", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var baseline *httptest.ResponseRecorder
			for _, localized := range []bool{false, true} {
				c, service := fixture(t)
				r := request(body)
				r.Header.Set("Accept-Language", "fi")
				switch tc.name {
				case "input":
					r.Header.Del("Idempotency-Key")
				case "origin":
					r.Header.Set("Origin", "https://foreign.test")
				case "https":
					r.URL.Scheme = "http"
					r.TLS = nil
				case "path":
					r.URL.Path = "/wrong"
				case "method":
					r.Method = http.MethodGet
				case "host":
					r.Host = "foreign.test"
				case "rate limited":
					resolver, err := identityhttp.NewNetworkResolver(c.Network)
					if err != nil {
						t.Fatal(err)
					}
					facts, err := resolver.Resolve(r)
					if err != nil {
						t.Fatal(err)
					}
					for range 10 {
						if _, err := c.Rate.AdmitDeliveryIP(t.Context(), facts, "identity.magic-link.request"); err != nil {
							t.Fatal("could not establish exhausted IP admission", err)
						}
					}
				case "rate outage":
					service.rate.fail = true
				case "native denial":
					service.outcome = identity.CommitOutcomeNotCommitted
				case "conflict":
					service.outcome = identity.CommitOutcomeConflict
				case "in progress":
					service.outcome = identity.CommitOutcomeInProgress
				case "unknown":
					service.outcome = identity.CommitOutcomeUnknown
				case "committed error":
					service.failure = errors.New("private native diagnostic")
				}
				if localized {
					config := requestErrorLocalization(t)
					c.Localization = &config
				}
				h, err := magiclinkhttp.NewRequestHandler(c)
				if err != nil {
					t.Fatal(err)
				}
				out := httptest.NewRecorder()
				h.ServeHTTP(out, r)
				document := requestErrorDocument(t, out)
				if out.Code != tc.status || string(document["accepted"]) != "false" || string(document["error"]) != `"`+tc.code+`"` || string(document["commitOutcome"]) != `"`+tc.outcome+`"` {
					t.Fatal("public classification or original commit outcome changed")
				}
				if tc.native && (service.calls != 1 || string(document["commandID"]) != `"AQEBAQEBAQEBAQEBAQEBAQ"`) || !tc.native && (service.calls != 0 || document["commandID"] != nil) {
					t.Fatal("request command or admission boundary changed")
				}
				assertRequestErrorCustody(t, out)
				if !localized {
					if document["message"] != nil || out.Header().Get("Content-Language") != "" || slices.Contains(out.Header().Values("Vary"), "Accept-Language") {
						t.Fatal("legacy request unexpectedly selected localization")
					}
					baseline = out
					continue
				}
				var message string
				if json.Unmarshal(document["message"], &message) != nil || message != "Pyyntöä ei voitu käsitellä: "+tc.code || out.Header().Get("Content-Language") != "fi" {
					t.Fatal("recognized public error lacks selected safe message")
				}
				delete(document, "message")
				actual, err := json.Marshal(document)
				if err != nil {
					t.Fatal(err)
				}
				if baseline == nil {
					t.Fatal("localized response has no legacy baseline")
				}
				original, err := json.Marshal(requestErrorDocument(t, baseline))
				if err != nil || !bytes.Equal(actual, original) {
					t.Fatal("localized response changed machine envelope")
				}
				for _, header := range []string{"Allow", "Retry-After", "Content-Type", "Cache-Control", "X-Content-Type-Options"} {
					if out.Header().Get(header) != baseline.Header().Get(header) {
						t.Fatalf("localization changed %s", header)
					}
				}
				if tc.code == "rate_limited" || tc.code == "in_progress" {
					if out.Header().Get("Retry-After") == "" {
						t.Fatal("retry context was omitted")
					}
				}
			}
		})
	}
}

func TestRequestErrorLocalizationLeavesNeutralAcceptedBytesUnchanged(t *testing.T) {
	var baseline []byte
	for _, localized := range []bool{false, true} {
		c, service := fixture(t)
		c.DeliveryLocale = &magiclinkhttp.RequestDeliveryLocaleConfig{SupportedLocales: []string{"en", "fi"}, DefaultLocale: "en"}
		if localized {
			config := requestErrorLocalization(t)
			c.Localization = &config
		}
		h, err := magiclinkhttp.NewRequestHandler(c)
		if err != nil {
			t.Fatal(err)
		}
		r := request(body)
		r.Header.Set("Accept-Language", "fi")
		out := httptest.NewRecorder()
		h.ServeHTTP(out, r)
		document := requestErrorDocument(t, out)
		if out.Code != 200 || len(document) != 3 || string(document["accepted"]) != "true" || string(document["commitOutcome"]) != `"committed"` || string(document["commandID"]) != `"AQEBAQEBAQEBAQEBAQEBAQ"` || out.Header().Get("Content-Language") != "" {
			t.Fatal("localized request changed neutral acknowledgement")
		}
		if !slices.Equal(service.last.DeliveryLocales, []string{"fi", "en"}) || service.calls != 1 || service.reads != 1 {
			t.Fatal("error text selection changed native template or admission")
		}
		assertRequestErrorCustody(t, out)
		if localized && !bytes.Equal(baseline, out.Body.Bytes()) {
			t.Fatal("error localization changed accepted response bytes")
		}
		baseline = bytes.Clone(out.Body.Bytes())
	}
}
