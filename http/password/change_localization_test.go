package passwordhttp_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	passwordhttp "github.com/faustbrian/go-identity/http/password"
	"github.com/faustbrian/go-identity/i18n"
	"github.com/faustbrian/go-identity/session"
	openapi "github.com/faustbrian/go-openapi/v2"
	"github.com/faustbrian/go-openapi/v2/parse"
	"github.com/faustbrian/go-openapi/v2/validate"
)

func changeLocalization(t *testing.T) passwordhttp.ChangeLocalizationConfig {
	t.Helper()
	config := passwordhttp.ChangeLocalizationConfig{DefaultLocale: "en"}
	for _, locale := range []string{"en", "fi"} {
		var messages []i18n.Message
		for _, code := range []string{"invalid_request", "origin_or_csrf_denied", "not_found", "method_not_allowed", "misdirected_request", "rate_limited", "denied", "unavailable", "conflict", "in_progress"} {
			messages = append(messages, i18n.Message{ID: i18n.MessageID("identity.password.change." + code), Template: locale + ": " + code})
		}
		catalog, err := i18n.NewCatalog(locale, messages)
		if err != nil {
			t.Fatal(err)
		}
		config.Catalogs = append(config.Catalogs, catalog)
	}
	return config
}

func TestChangeLocalizationNegotiatesBoundedHeaderAndFreezesCatalogs(t *testing.T) {
	for _, tc := range []struct {
		name      string
		languages []string
		locale    string
	}{
		{"weighted-region", []string{"fi-FI,en;q=0.5"}, "fi"},
		{"default-ignores-cookie", nil, "en"},
		{"unsupported", []string{"de"}, "en"},
		{"malformed", []string{"fi;q=broken"}, "en"},
		{"repeated-fields", []string{"fi", "en"}, "en"},
		{"repeated-ranges", []string{"fi,FI;q=0.5"}, "en"},
		{"oversized", []string{strings.Repeat("x", 4097)}, "en"},
		{"excludes-all", []string{"*;q=0"}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newChange(t, session.CredentialCookie)
			f.work.result.Outcome = identity.CommitOutcomeUnknown
			f.work.err = errors.New("private native diagnostic")
			config := changeLocalization(t)
			f.config.Localization = &config
			handler, err := passwordhttp.NewChangeHandler(f.config)
			if err != nil {
				t.Fatal(err)
			}
			for i := range config.Catalogs {
				for j := range config.Catalogs[i].Messages {
					config.Catalogs[i].Messages[j].Template = "changed after construction"
				}
			}
			config.DefaultLocale = "fi"
			r := changeRequest(f)
			r.AddCookie(&http.Cookie{Name: "locale", Value: "fi"})
			for _, language := range tc.languages {
				r.Header.Add("Accept-Language", language)
			}
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, r)
			var body map[string]any
			if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
				t.Fatal(err)
			}
			message, exists := body["message"]
			if w.Code != 503 || body["error"] != "unavailable" || body["commitOutcome"] != "unknown" || body["commandID"] != string(changeCommandID) || body["recovery"] == nil || body["changed"] != false || w.Header().Get("Content-Language") != tc.locale || !slices.Contains(w.Header().Values("Vary"), "Accept-Language") {
				t.Fatal("localization changed original error or recovery scope", w.Code, body, w.Header())
			}
			if tc.locale == "" && exists || tc.locale != "" && message != tc.locale+": unavailable" {
				t.Fatal("wrong translation or machine-only fallback", body)
			}
			if f.work.calls != 1 || f.work.proofReads != 1 || f.reader.calls != 1 || f.rate.calls != 1 || f.work.last.Password.Len() != 0 || w.Header().Get("Set-Cookie") != "" || w.Header().Get("X-CSRF-Token") != "" || w.Header().Get("Cache-Control") != "no-store" {
				t.Fatal("localization changed native admission or credential custody")
			}
		})
	}
}

func TestChangeLocalizationPreservesEveryExistingErrorEnvelope(t *testing.T) {
	for _, scenario := range []struct {
		name   string
		status int
		code   string
		retry  string
	}{
		{"invalid-request", 400, "invalid_request", ""},
		{"origin", 403, "origin_or_csrf_denied", ""},
		{"path", 404, "not_found", ""},
		{"method", 405, "method_not_allowed", ""},
		{"host", 421, "misdirected_request", ""},
		{"session-denied", 401, "denied", ""},
		{"rate-limited", 429, "rate_limited", "1"},
		{"proof-outage", 503, "unavailable", ""},
		{"native-denied", 403, "denied", ""},
		{"native-error", 503, "unavailable", ""},
		{"unknown", 503, "unavailable", ""},
		{"conflict", 409, "conflict", ""},
		{"in-progress", 409, "in_progress", "2"},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			var original map[string]any
			for _, selected := range []bool{false, true} {
				f := newChange(t, session.CredentialCookie)
				r := changeRequest(f)
				r.Header.Set("Accept-Language", "fi")
				switch scenario.name {
				case "invalid-request":
					r.URL.RawQuery = "unexpected=value"
				case "origin":
					r.Header.Set("Origin", "https://foreign.test")
				case "path":
					r.URL.Path = "/foreign"
				case "method":
					r.Method = http.MethodGet
				case "host":
					r.Host = "foreign.test"
				case "session-denied":
					f.reader.observation.Active = false
				case "rate-limited":
					f.rate.limited = true
				case "proof-outage":
					f.work.proofErr = errors.New("private proof diagnostic")
				case "native-denied":
					f.work.result.Outcome, f.work.result.CommandID, f.work.err = identity.CommitOutcomeInvalid, "", identity.ForbiddenError{}
				case "native-error":
					f.work.err = errors.New("private account diagnostic")
				case "unknown":
					f.work.result.Outcome = identity.CommitOutcomeUnknown
					f.work.err = identity.UnknownCommitError{CommandID: f.work.result.CommandID}
				case "conflict":
					f.work.result.Outcome, f.work.result.CommandID, f.work.err = identity.CommitOutcomeConflict, "", identity.ConflictError{}
				case "in-progress":
					f.work.result.Outcome, f.work.err = identity.CommitOutcomeInProgress, identity.InProgressError{RetryAfter: 1500 * time.Millisecond}
				}
				if selected {
					config := changeLocalization(t)
					f.config.Localization = &config
				}
				w := serveChange(t, f, r)
				var body map[string]any
				if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
					t.Fatal(err)
				}
				if w.Code != scenario.status || body["error"] != scenario.code || w.Header().Get("Retry-After") != scenario.retry || body["changed"] != false || body["credentialVersion"] != nil || body["authorityInvalidated"] != nil || f.work.last.Password.Len() != 0 {
					t.Fatal("localization changed original classification or custody", w.Code, body, w.Header())
				}
				if scenario.name == "method" && w.Header().Get("Allow") != http.MethodPost {
					t.Fatal("localized method denial lost Allow")
				}
				if strings.Contains(w.Body.String(), "private") || strings.Contains(w.Body.String(), "synthetic-new-password") {
					t.Fatal("localized error disclosed private diagnostics or password")
				}
				if selected {
					if body["message"] != "fi: "+scenario.code || w.Header().Get("Content-Language") != "fi" {
						t.Fatal("missing localized public message", body)
					}
					delete(body, "message")
					if !reflect.DeepEqual(original, body) {
						t.Fatal("localization changed original closed recovery envelope", original, body)
					}
				} else {
					if body["message"] != nil || w.Header().Get("Content-Language") != "" || slices.Contains(w.Header().Values("Vary"), "Accept-Language") {
						t.Fatal("unselected change acquired localization")
					}
					original = body
				}
			}
		})
	}
}

func TestChangeLocalizationSuccessAndRenderingFallbackStayUnchanged(t *testing.T) {
	var original []byte
	for _, selected := range []bool{false, true} {
		f := newChange(t, session.CredentialBearer)
		if selected {
			config := changeLocalization(t)
			f.config.Localization = &config
		}
		r := changeRequest(f)
		r.Header.Set("Accept-Language", "fi")
		w := serveChange(t, f, r)
		if w.Code != 200 || w.Header().Get("Content-Language") != "" || slices.Contains(w.Header().Values("Vary"), "Accept-Language") || f.work.calls != 1 || f.work.last.Password.Len() != 0 {
			t.Fatal("successful change acquired localization or retained custody")
		}
		if selected && !bytes.Equal(original, w.Body.Bytes()) {
			t.Fatal("localization changed successful response bytes")
		}
		original = bytes.Clone(w.Body.Bytes())
	}
	for _, mode := range []string{"fallback", "oversized", "canceled"} {
		t.Run(mode, func(t *testing.T) {
			f := newChange(t, session.CredentialBearer)
			f.work.err = identity.ForbiddenError{}
			config := changeLocalization(t)
			message := `<public> & "quoted"`
			if mode == "oversized" {
				message = strings.Repeat("<", 8192)
			}
			for i := range config.Catalogs[0].Messages {
				config.Catalogs[0].Messages[i].Template = message
			}
			config.Catalogs[1].Messages = config.Catalogs[1].Messages[:1]
			f.config.Localization = &config
			r := changeRequest(f)
			r.Header.Set("Accept-Language", "fi")
			if mode == "canceled" {
				ctx, cancel := context.WithCancel(r.Context())
				cancel()
				r = r.WithContext(ctx)
			}
			w := serveChange(t, f, r)
			var body map[string]any
			if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
				t.Fatal(err)
			}
			if mode == "canceled" {
				if w.Code != 503 || body["error"] != "unavailable" || f.work.calls != 0 || body["message"] != nil || w.Header().Get("Content-Language") != "" {
					t.Fatal("canceled operation localized or entered native change", w.Code, body)
				}
			} else if w.Code != 403 || body["error"] != "denied" || body["commitOutcome"] != "committed" {
				t.Fatal("rendering changed original historical denial", w.Code, body)
			} else if mode == "oversized" {
				if body["message"] != nil || w.Header().Get("Content-Language") != "" || w.Body.Len() > 16384 {
					t.Fatal("oversized final JSON did not retain bounded machine-only error")
				}
			} else if body["message"] != message || w.Header().Get("Content-Language") != "en" || strings.Contains(w.Body.String(), "<public>") {
				t.Fatal("fallback language or JSON escaping changed", body, w.Header())
			}
		})
	}
}

func TestChangeLocalizationRequiresCompleteParameterFreeDefault(t *testing.T) {
	f := newChange(t, session.CredentialBearer)
	baseline := changeLocalization(t)
	for _, missing := range baseline.Catalogs[0].Messages {
		t.Run(string(missing.ID), func(t *testing.T) {
			config := changeLocalization(t)
			config.Catalogs[0].Messages = slices.DeleteFunc(config.Catalogs[0].Messages, func(m i18n.Message) bool { return m.ID == missing.ID })
			f.config.Localization = &config
			if _, err := passwordhttp.NewChangeHandler(f.config); !errors.Is(err, identityhttp.ErrInvalidInput) {
				t.Fatal("missing default message accepted", err)
			}
		})
	}
	for _, mutate := range []func(*passwordhttp.ChangeLocalizationConfig){
		func(c *passwordhttp.ChangeLocalizationConfig) { c.DefaultLocale = "EN" },
		func(c *passwordhttp.ChangeLocalizationConfig) { c.DefaultLocale = "de" },
		func(c *passwordhttp.ChangeLocalizationConfig) { c.Catalogs = nil },
		func(c *passwordhttp.ChangeLocalizationConfig) {
			for i := range c.Catalogs {
				c.Catalogs[i].Messages[0].Template = `{{value "detail" "plain-text"}}`
				c.Catalogs[i].Messages[0].Placeholders = []i18n.ParameterSpec{{Name: "detail", Kind: identity.AttributeString, Context: i18n.ParameterPlainText}}
			}
		},
	} {
		config := changeLocalization(t)
		mutate(&config)
		f.config.Localization = &config
		if _, err := passwordhttp.NewChangeHandler(f.config); !errors.Is(err, identityhttp.ErrInvalidInput) {
			t.Fatal("invalid localization configuration accepted", err)
		}
	}
}

func TestChangeLocalizationWireRestrictsMessageToSelectedAttemptErrors(t *testing.T) {
	for _, selected := range []bool{false, true} {
		f := newChange(t, session.CredentialCookie)
		f.work.result.Outcome = identity.CommitOutcomeUnknown
		if selected {
			config := changeLocalization(t)
			f.config.Localization = &config
		}
		feature, err := passwordhttp.NewChangeFeature(f.config)
		if err != nil {
			t.Fatal(err)
		}
		handler, document, err := identityhttp.NewDocumentedHandler(context.Background(), identityhttp.DocumentConfig{Title: "Localized change", Version: "1"}, identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
		if err != nil {
			t.Fatal(err)
		}
		r := changeRequest(f)
		r.Header.Set("Accept-Language", "fi")
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Code != http.StatusServiceUnavailable {
			t.Fatal("documented change did not retain the native unknown result", w.Code)
		}
		parsed, err := openapi.ParseJSON(context.Background(), bytes.NewReader(document.JSON()), parse.DefaultLimits())
		if err != nil {
			t.Fatal(err)
		}
		for _, status := range []string{"200", "503"} {
			node := parsed.Raw()
			for _, key := range []string{"paths", "/v1/password/change", "post", "responses", status, "content", "application/json", "schema"} {
				var ok bool
				node, ok = node.Lookup(key)
				if !ok {
					t.Fatal("missing change wire schema", key)
				}
			}
			body := w.Body.Bytes()
			if status == "200" {
				body = []byte(`{"changed":true,"commandID":"AQEBAQEBAQEBAQEBAQEBAQ","commitOutcome":"committed","credentialVersion":2,"authorityInvalidated":true,"sessionRevocation":{"status":"completed","authorityVersion":4,"disposition":"revoke-other"},"recovery":{"commandID":"AQEBAQEBAQEBAQEBAQEBAQ","tenantID":"tenant-a","userID":"user-a","actorID":"user-a","actorKind":"user","operationID":"identity.password.change","recordID":"password-a"}}`)
			}
			var candidate map[string]any
			if err := json.Unmarshal(body, &candidate); err != nil {
				t.Fatal(err)
			}
			for _, withMessage := range []bool{false, true} {
				if withMessage {
					candidate["message"] = "public translation"
				} else {
					delete(candidate, "message")
				}
				encoded, err := json.Marshal(candidate)
				if err != nil {
					t.Fatal(err)
				}
				instance, err := parse.JSON(context.Background(), bytes.NewReader(encoded), parse.DefaultLimits())
				if err != nil {
					t.Fatal(err)
				}
				report, err := validate.SchemaInstance(context.Background(), parsed, node, instance, validate.InstanceOptions{Direction: validate.DirectionResponse})
				want := !withMessage || selected && status == "503"
				if err != nil || report.Valid() != want {
					t.Fatal("wire accepted message outside selected error or rejected original recovery", selected, status, withMessage, err)
				}
			}
			if status == "503" {
				for _, body := range []string{`{"error":"unavailable"}`, `{"error":"unavailable","message":"public translation"}`} {
					instance, err := parse.JSON(context.Background(), strings.NewReader(body), parse.DefaultLimits())
					if err != nil {
						t.Fatal(err)
					}
					report, err := validate.SchemaInstance(context.Background(), parsed, node, instance, validate.InstanceOptions{Direction: validate.DirectionResponse})
					if err != nil || report.Valid() != !strings.Contains(body, "message") {
						t.Fatal("localization changed the shared bare-error projection", selected, err)
					}
				}
			}
		}
		var wire struct {
			Paths map[string]map[string]struct {
				Parameters []struct{ Name string }
				Responses  map[string]struct{ Headers map[string]json.RawMessage }
			}
		}
		if err := json.Unmarshal(document.JSON(), &wire); err != nil {
			t.Fatal(err)
		}
		operation := wire.Paths["/v1/password/change"]["post"]
		language := false
		for _, parameter := range operation.Parameters {
			language = language || parameter.Name == "Accept-Language"
		}
		if language != selected || operation.Responses["200"].Headers["Content-Language"] != nil || operation.Responses["200"].Headers["Vary"] != nil || operation.Responses["408"].Headers["Content-Language"] != nil {
			t.Fatal("localization metadata escaped selected error responses")
		}
		for _, status := range []string{"400", "401", "403", "404", "405", "409", "421", "429", "503"} {
			if (operation.Responses[status].Headers["Content-Language"] != nil) != selected || (operation.Responses[status].Headers["Vary"] != nil) != selected {
				t.Fatal("wire header selection disagrees with error localization", status)
			}
		}
		for _, status := range []string{"409", "429"} {
			if operation.Responses[status].Headers["Retry-After"] == nil {
				t.Fatal("localized wire lost existing retry header", status)
			}
		}
	}
}
