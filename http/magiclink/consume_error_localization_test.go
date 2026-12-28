package magiclinkhttp_test

import (
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	magiclinkhttp "github.com/faustbrian/go-identity/http/magiclink"
	"github.com/faustbrian/go-identity/i18n"
	"github.com/faustbrian/go-identity/magiclink"
	"github.com/faustbrian/go-identity/session"
)

func consumeErrorLocalization(t *testing.T) *magiclinkhttp.ConsumeLocalizationConfig {
	t.Helper()
	config := &magiclinkhttp.ConsumeLocalizationConfig{DefaultLocale: "en"}
	for _, locale := range []string{"en", "fi"} {
		var messages []i18n.Message
		for _, code := range []string{"invalid_request", "origin_denied", "https_required", "not_found", "method_not_allowed", "misdirected_request", "rate_limited", "denied", "unavailable", "conflict", "in_progress", "replay", "superseded", "expired", "unknown"} {
			messages = append(messages, i18n.Message{ID: i18n.MessageID("identity.magic-link.consume." + code), Template: locale + ": " + code})
		}
		catalog, err := i18n.NewCatalog(locale, messages)
		if err != nil {
			t.Fatal(err)
		}
		config.Catalogs = append(config.Catalogs, catalog)
	}
	return config
}

func consumeErrorBody(t *testing.T, response *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var body map[string]any
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	return body
}

func TestConsumeErrorLocalizationNegotiatesBoundedPublicHint(t *testing.T) {
	for _, tc := range []struct {
		name      string
		languages []string
		locale    string
	}{
		{"finnish", []string{"fi-FI,en;q=0.5"}, "fi"},
		{"absent-ignores-locale-cookie", nil, "en"},
		{"unsupported", []string{"de"}, "en"},
		{"malformed", []string{"fi;q=broken"}, "en"},
		{"duplicate-fields", []string{"fi", "en"}, "en"},
		{"duplicate-ranges", []string{"fi,FI;q=0.5"}, "en"},
		{"oversized", []string{strings.Repeat("x", 4097)}, "en"},
		{"excluded", []string{"*;q=0"}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			config, work, raw := consumeFixture(t)
			config.Localization = consumeErrorLocalization(t)
			work.result = func(r magiclink.ConsumeRequest) (magiclink.ConsumeResult, error) {
				return magiclink.ConsumeResult{Outcome: identity.CommitOutcomeNotCommitted, Session: session.IssueResult{CommandID: r.CommandID, CommitOutcome: identity.CommitOutcomeNotCommitted}}, nil
			}
			handler, err := magiclinkhttp.NewConsumeHandler(config)
			if err != nil {
				t.Fatal(err)
			}
			for i := range config.Localization.Catalogs {
				for j := range config.Localization.Catalogs[i].Messages {
					config.Localization.Catalogs[i].Messages[j].Template = "changed after construction"
				}
			}
			request := consumeRequest(raw)
			request.AddCookie(&http.Cookie{Name: "locale", Value: "fi"})
			for _, language := range tc.languages {
				request.Header.Add("Accept-Language", language)
			}
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			body := consumeErrorBody(t, response)
			if response.Code != http.StatusForbidden || body["error"] != "denied" || body["signedIn"] != false || body["commitOutcome"] != "not_committed" || body["commandID"] != "AQEBAQEBAQEBAQEBAQEBAQ" {
				t.Fatal("locale selection changed native denial", response.Code, body)
			}
			message, hasMessage := body["message"]
			if tc.locale == "" && hasMessage || tc.locale != "" && message != tc.locale+": denied" {
				t.Fatal("wrong public translation or machine-only fallback", body)
			}
			if response.Header().Get("Content-Language") != tc.locale || !slices.Contains(response.Header().Values("Vary"), "Accept-Language") || response.Header().Get("Cache-Control") != "no-store" || response.Body.Len() > 16384 {
				t.Fatal("unbounded or incorrectly marked localized response", response.Header())
			}
			if work.reads != 1 || work.calls != 1 || work.rate.calls != 2 || response.Header().Get("Set-Cookie") != "" || response.Header().Get("X-CSRF-Token") != "" || response.Header().Get("X-MFA-Token") != "" {
				t.Fatal("locale selection changed admission or credential custody")
			}
		})
	}
}

func TestConsumeErrorLocalizationPreservesNativeMachineSemantics(t *testing.T) {
	for _, scenario := range []struct {
		name    string
		status  int
		code    string
		outcome string
		retry   string
		reads   int
		calls   int
		rates   int
	}{
		{"invalid-request", 400, "invalid_request", "none", "", 0, 0, 0},
		{"rate-outage", 503, "unavailable", "none", "", 0, 0, 1},
		{"source-outage", 503, "unavailable", "none", "", 1, 0, 1},
		{"denied", 403, "denied", "not_committed", "", 1, 1, 2},
		{"conflict", 409, "conflict", "conflict", "", 1, 1, 2},
		{"in-progress", http.StatusAccepted, "in_progress", "in_progress", "2", 1, 1, 2},
		{"unknown", http.StatusAccepted, "unknown", "unknown", "", 1, 1, 2},
		{"unknown-outage", http.StatusAccepted, "unknown", "unknown", "", 1, 1, 2},
		{"unknown-typed", http.StatusAccepted, "unknown", "unknown", "", 1, 1, 2},
		{"in-progress-typed", http.StatusAccepted, "in_progress", "in_progress", "3", 1, 1, 2},
		{"unknown-superseded", 409, "superseded", "unknown", "", 1, 1, 2},
		{"replay", 409, "replay", "committed", "", 1, 1, 2},
		{"superseded", 409, "superseded", "committed", "", 1, 1, 2},
		{"committed-error", 503, "unavailable", "committed", "", 1, 1, 2},
		{"challenge-error", 503, "unavailable", "committed", "", 1, 1, 2},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			var original map[string]any
			var originalHeaders http.Header
			for _, selected := range []bool{false, true} {
				config, work, raw := consumeFixture(t)
				if selected {
					config.Localization = consumeErrorLocalization(t)
				}
				work.result = func(r magiclink.ConsumeRequest) (magiclink.ConsumeResult, error) {
					out := consumingIssuance(t, config, r)
					switch scenario.name {
					case "denied":
						out.Outcome = identity.CommitOutcomeNotCommitted
					case "conflict":
						out.Outcome = identity.CommitOutcomeConflict
					case "in-progress":
						out.Outcome = identity.CommitOutcomeInProgress
						out.Session.RetryAfter = 1500 * time.Millisecond
					case "unknown":
						out.Outcome = identity.CommitOutcomeUnknown
					case "replay":
						out.Session.Replayed = true
					case "superseded":
						return out, magiclink.SupersededError{}
					case "unknown-outage", "unknown-typed", "unknown-superseded", "in-progress-typed":
						out.Outcome = identity.CommitOutcomeUnknown
						out.Session.CommitOutcome = out.Outcome
						switch scenario.name {
						case "unknown-outage":
							return out, identity.UnavailableError{}
						case "unknown-typed":
							return out, identity.UnknownCommitError{CommandID: r.CommandID}
						case "in-progress-typed":
							return out, identity.InProgressError{CommandID: r.CommandID, RetryAfter: 2500 * time.Millisecond}
						}
						return out, magiclink.SupersededError{}
					case "committed-error":
						return out, errors.New("private native account diagnostic")
					case "challenge-error":
						var fields map[string]string
						if err := json.Unmarshal([]byte(raw), &fields); err != nil {
							t.Fatal(err)
						}
						proof, err := capability.ParseProof(fields["token"], capability.DefaultLimits())
						if err != nil {
							t.Fatal(err)
						}
						out.Challenge = magiclink.MFAChallengeResult{ID: "AwMDAwMDAwMDAwMDAwMDAw", Proof: proof, Method: "totp", ExpiresAt: config.Now().Add(time.Minute)}
						return out, errors.New("private challenge diagnostic")
					}
					out.Session.CommitOutcome = out.Outcome
					return out, nil
				}
				request := consumeRequest(raw)
				request.Header.Set("Accept-Language", "fi")
				switch scenario.name {
				case "invalid-request":
					request.URL.RawQuery = "unexpected=value"
				case "rate-outage":
					work.rate.fail = true
				case "source-outage":
					work.sourceError = errors.New("private source diagnostic")
				}
				handler, err := magiclinkhttp.NewConsumeHandler(config)
				if err != nil {
					t.Fatal(err)
				}
				response := httptest.NewRecorder()
				handler.ServeHTTP(response, request)
				body := consumeErrorBody(t, response)
				if response.Code != scenario.status || body["error"] != scenario.code || body["commitOutcome"] != scenario.outcome || body["signedIn"] != false || response.Header().Get("Retry-After") != scenario.retry {
					t.Fatal("localized error changed native classification", selected, response.Code, body, response.Header())
				}
				if work.reads != scenario.reads || work.calls != scenario.calls || work.rate.calls != scenario.rates {
					t.Fatal("localization changed native or rate execution", selected, work.reads, work.calls, work.rate.calls)
				}
				for _, name := range []string{"Set-Cookie", "X-CSRF-Token", "X-MFA-Token", "Location", "Authorization"} {
					if response.Header().Get(name) != "" {
						t.Fatal("error disclosed credential or redirected", name)
					}
				}
				var fields map[string]string
				if err := json.Unmarshal([]byte(raw), &fields); err != nil {
					t.Fatal(err)
				}
				for _, private := range []string{fields["token"], "private", "user-a", "grant-a", "challengeRequired", "challengeID", "challengeMethod", "challengeExpiresAt", "sessionID"} {
					if strings.Contains(response.Body.String(), private) {
						t.Fatal("public error disclosed secret, challenge or diagnostic")
					}
				}
				if selected {
					if body["message"] != "fi: "+scenario.code || response.Header().Get("Content-Language") != "fi" || response.Body.Len() > 16384 {
						t.Fatal("missing bounded canonical public translation", body)
					}
					delete(body, "message")
					if !maps.Equal(original, body) {
						t.Fatal("localized projection changed machine fields", original, body)
					}
					headers := response.Header().Clone()
					headers.Del("Content-Language")
					headers.Del("Vary")
					if !maps.EqualFunc(originalHeaders, headers, slices.Equal[[]string]) {
						t.Fatal("localized projection changed non-language headers", originalHeaders, headers)
					}
				} else {
					if _, present := body["message"]; present || response.Header().Get("Content-Language") != "" || response.Header().Get("Vary") != "" {
						t.Fatal("default constructor selected localization")
					}
					original, originalHeaders = body, response.Header().Clone()
				}
			}
		})
	}
}

func TestConsumeErrorLocalizationDefaultBytesIgnoreLanguageHint(t *testing.T) {
	var originalBody string
	var originalHeaders http.Header
	for _, language := range []string{"", "fi-FI,en;q=0.5"} {
		config, work, raw := consumeFixture(t)
		work.result = func(r magiclink.ConsumeRequest) (magiclink.ConsumeResult, error) {
			return magiclink.ConsumeResult{Outcome: identity.CommitOutcomeNotCommitted, Session: session.IssueResult{CommandID: r.CommandID, CommitOutcome: identity.CommitOutcomeNotCommitted}}, nil
		}
		handler, err := magiclinkhttp.NewConsumeHandler(config)
		if err != nil {
			t.Fatal(err)
		}
		request := consumeRequest(raw)
		if language != "" {
			request.Header.Set("Accept-Language", language)
		}
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		want := "{\"signedIn\":false,\"commitOutcome\":\"not_committed\",\"commandID\":\"AQEBAQEBAQEBAQEBAQEBAQ\",\"error\":\"denied\"}\n"
		if response.Code != http.StatusForbidden || response.Body.String() != want || response.Header().Get("Content-Language") != "" || response.Header().Get("Vary") != "" {
			t.Fatal("ordinary consume response bytes or headers changed", response.Code, response.Body.String(), response.Header())
		}
		if language == "" {
			originalBody, originalHeaders = response.Body.String(), response.Header().Clone()
		} else if response.Body.String() != originalBody || !maps.EqualFunc(originalHeaders, response.Header(), slices.Equal[[]string]) {
			t.Fatal("unselected language hint changed default response")
		}
	}
}

func TestConsumeErrorLocalizationDoesNotChangeAuthenticatedProjection(t *testing.T) {
	for _, selected := range []bool{false, true} {
		config, work, raw := consumeFixture(t)
		if selected {
			config.Localization = consumeErrorLocalization(t)
		}
		work.result = func(r magiclink.ConsumeRequest) (magiclink.ConsumeResult, error) {
			return consumingIssuance(t, config, r), nil
		}
		handler, err := magiclinkhttp.NewConsumeHandler(config)
		if err != nil {
			t.Fatal(err)
		}
		request := consumeRequest(raw)
		request.Header.Set("Accept-Language", "fi")
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		want := "{\"signedIn\":true,\"commitOutcome\":\"committed\",\"commandID\":\"AQEBAQEBAQEBAQEBAQEBAQ\",\"sessionID\":\"session-a\"}\n"
		if response.Code != 200 || response.Body.String() != want || response.Header().Get("Content-Language") != "" || response.Header().Get("Vary") != "" || response.Header().Get("X-MFA-Token") != "" {
			t.Fatal("error localization changed authenticated success projection", selected, response.Code, response.Body.String(), response.Header())
		}
		cookies := response.Result().Cookies()
		if len(cookies) != 1 || cookies[0].Name != "__Host-identity_session" || cookies[0].Value == "" || !cookies[0].Secure || !cookies[0].HttpOnly || response.Header().Get("Cache-Control") != "no-store" {
			t.Fatal("error localization changed native cookie custody")
		}
		if _, err := session.ParseCSRFToken(response.Header().Get("X-CSRF-Token")); err != nil || work.reads != 1 || work.calls != 1 || work.rate.calls != 2 {
			t.Fatal("error localization changed synchronizer or native admission")
		}
	}
}

func TestConsumeErrorLocalizationRejectsIncompleteDefaultCatalog(t *testing.T) {
	config, work, _ := consumeFixture(t)
	localization := consumeErrorLocalization(t)
	localization.Catalogs[0].Messages = localization.Catalogs[0].Messages[:1]
	config.Localization = localization
	if _, err := magiclinkhttp.NewConsumeHandler(config); err == nil {
		t.Fatal("partial default public error catalog accepted")
	}
	if work.reads != 0 || work.calls != 0 || work.rate.calls != 0 {
		t.Fatal("localization construction performed native work")
	}
}

func TestConsumeErrorLocalizationBoundsEncodedPublicResponse(t *testing.T) {
	config, work, raw := consumeFixture(t)
	config.Localization = consumeErrorLocalization(t)
	for i := range config.Localization.Catalogs {
		for j := range config.Localization.Catalogs[i].Messages {
			// A valid literal can exceed the response budget after JSON escaping.
			config.Localization.Catalogs[i].Messages[j].Template = strings.Repeat("<", 4096)
		}
	}
	work.result = func(r magiclink.ConsumeRequest) (magiclink.ConsumeResult, error) {
		return magiclink.ConsumeResult{Outcome: identity.CommitOutcomeNotCommitted, Session: session.IssueResult{CommandID: r.CommandID, CommitOutcome: identity.CommitOutcomeNotCommitted}}, nil
	}
	handler, err := magiclinkhttp.NewConsumeHandler(config)
	if err != nil {
		t.Fatal(err)
	}
	request := consumeRequest(raw)
	request.Header.Set("Accept-Language", "fi")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	body := consumeErrorBody(t, response)
	if response.Code != http.StatusForbidden || body["error"] != "denied" || body["commitOutcome"] != "not_committed" || body["commandID"] != "AQEBAQEBAQEBAQEBAQEBAQ" || body["signedIn"] != false || response.Body.Len() > 16384 {
		t.Fatal("oversized translation changed or exceeded bounded native denial")
	}
	if _, exists := body["message"]; exists || response.Header().Get("Content-Language") != "" || !slices.Contains(response.Header().Values("Vary"), "Accept-Language") {
		t.Fatal("oversized translation did not fall back to machine-only response")
	}
	if work.reads != 1 || work.calls != 1 || work.rate.calls != 2 || response.Header().Get("Set-Cookie") != "" || response.Header().Get("X-CSRF-Token") != "" || response.Header().Get("X-MFA-Token") != "" {
		t.Fatal("oversized translation changed admission or disclosed credentials")
	}
}
