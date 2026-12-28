package passwordhttp_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	passwordhttp "github.com/faustbrian/go-identity/http/password"
	"github.com/faustbrian/go-identity/i18n"
	"github.com/faustbrian/go-identity/password"
	openapi "github.com/faustbrian/go-openapi/v2"
	"github.com/faustbrian/go-openapi/v2/parse"
	"github.com/faustbrian/go-openapi/v2/validate"
)

func signupLocalization(t *testing.T) passwordhttp.SignupLocalizationConfig {
	t.Helper()
	config := passwordhttp.SignupLocalizationConfig{DefaultLocale: "en"}
	for _, locale := range []string{"en", "fi"} {
		var messages []i18n.Message
		for _, code := range []string{"invalid_request", "origin_denied", "https_required", "not_found", "method_not_allowed", "misdirected_request", "rate_limited", "rate_limiter_unavailable", "denied", "unavailable", "conflict", "in_progress", "rejected", "password_breached"} {
			messages = append(messages, i18n.Message{ID: i18n.MessageID("identity.password.signup." + code), Template: locale + ": " + code})
		}
		catalog, err := i18n.NewCatalog(locale, messages)
		if err != nil {
			t.Fatal(err)
		}
		config.Catalogs = append(config.Catalogs, catalog)
	}
	return config
}

func signupLocalizedDocument(t *testing.T, c passwordhttp.SignupConfig, localization *passwordhttp.SignupLocalizationConfig) (http.Handler, []byte) {
	t.Helper()
	var feature identityhttp.Feature
	var err error
	if localization == nil {
		feature, err = passwordhttp.NewSignupFeature(c)
	} else {
		feature, err = passwordhttp.NewSignupFeatureWithLocalization(c, *localization)
	}
	if err != nil {
		t.Fatal(err)
	}
	handler, document, err := identityhttp.NewDocumentedHandler(context.Background(), identityhttp.DocumentConfig{Title: "Signup", Version: "1"}, identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
	if err != nil {
		t.Fatal(err)
	}
	return handler, document.JSON()
}

func TestSignupLocalizationNegotiatesOnlyExplicitBoundedHeader(t *testing.T) {
	for _, tc := range []struct {
		name      string
		languages []string
		locale    string
	}{
		{"finnish", []string{"fi-FI,en;q=0.5"}, "fi"},
		{"default-ignores-locale-cookie", nil, "en"},
		{"unsupported", []string{"de"}, "en"},
		{"malformed", []string{"fi;q=broken"}, "en"},
		{"duplicate-fields", []string{"fi", "en"}, "en"},
		{"duplicate-ranges", []string{"fi,FI;q=0.5"}, "en"},
		{"oversized", []string{strings.Repeat("x", 4097)}, "en"},
		{"excluded", []string{"*;q=0"}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, c, work, device := newSignup(t)
			work.result.Outcome = identity.CommitOutcomeNotCommitted
			work.result.VerificationRequired = false
			localization := signupLocalization(t)
			handler, _ := signupLocalizedDocument(t, c, &localization)
			for i := range localization.Catalogs {
				for j := range localization.Catalogs[i].Messages {
					localization.Catalogs[i].Messages[j].Template = "changed after construction"
				}
			}
			r := signupRequest(f, device)
			r.AddCookie(&http.Cookie{Name: "locale", Value: "fi"})
			for _, language := range tc.languages {
				r.Header.Add("Accept-Language", language)
			}
			w := signupRecorder(handler, r)
			var body map[string]any
			if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
				t.Fatal(err)
			}
			message, hasMessage := body["message"]
			if w.Code != 403 || body["error"] != "denied" || body["verificationRequired"] != false || body["commitOutcome"] != "not_committed" || w.Header().Get("Content-Language") != tc.locale || !slices.Contains(w.Header().Values("Vary"), "Accept-Language") {
				t.Fatal("language preference changed native signup denial", w.Code, body, w.Header())
			}
			if tc.locale == "" && hasMessage || tc.locale != "" && message != tc.locale+": denied" {
				t.Fatal("wrong translated denial or machine-only fallback", body)
			}
			if w.Header().Get("Set-Cookie") != "" || w.Header().Get("X-CSRF-Token") != "" || w.Header().Get("Retry-After") != "" || w.Header().Get("Cache-Control") != "no-store" || work.calls != 1 || work.reads != 1 || f.rate.calls != 2 || work.last.Password.Len() != 0 {
				t.Fatal("localization changed admission, secret cleanup or credential custody")
			}
		})
	}
}

func TestSignupLocalizationSupplementsOriginalOutcomeWithoutDiagnosticText(t *testing.T) {
	for _, scenario := range []struct {
		name   string
		status int
		code   string
		retry  string
	}{
		{"denied", 403, "denied", ""},
		{"invalid-request", 400, "invalid_request", ""},
		{"rate-outage", 503, "rate_limiter_unavailable", ""},
		{"source-outage", 503, "unavailable", ""},
		{"native-error", 503, "unavailable", ""},
		{"foreign-result", 503, "unavailable", ""},
		{"conflict", 409, "conflict", ""},
		{"in-progress", 409, "in_progress", "2"},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			var original map[string]any
			for _, selected := range []bool{false, true} {
				f, c, work, device := newSignup(t)
				r := signupRequest(f, device)
				r.Header.Set("Accept-Language", "fi")
				switch scenario.name {
				case "denied":
					work.result.Outcome = identity.CommitOutcomeNotCommitted
					work.result.VerificationRequired = false
				case "invalid-request":
					r.URL.RawQuery = "unexpected=value"
				case "rate-outage":
					f.rate.fail = true
				case "source-outage":
					work.sourceErr = errors.New("private provider source diagnostic")
				case "native-error":
					work.err = errors.New("private account lookup diagnostic")
				case "foreign-result":
					q, flow, _ := work.result.Recovery.Bindings()
					q.TenantID = "foreign-tenant"
					work.result.Recovery, _ = password.NewSignupRecovery(q, flow)
				case "conflict":
					work.result.Outcome = identity.CommitOutcomeConflict
					work.result.VerificationRequired = false
				case "in-progress":
					work.result.Outcome = identity.CommitOutcomeInProgress
					work.result.VerificationRequired = false
					work.result.RetryAfter = 1500 * time.Millisecond
				}
				var localization *passwordhttp.SignupLocalizationConfig
				if selected {
					config := signupLocalization(t)
					localization = &config
				}
				handler, _ := signupLocalizedDocument(t, c, localization)
				w := signupRecorder(handler, r)
				var body map[string]any
				if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
					t.Fatal(err)
				}
				if w.Code != scenario.status || body["error"] != scenario.code || w.Header().Get("Retry-After") != scenario.retry || w.Header().Get("Set-Cookie") != "" || w.Header().Get("X-CSRF-Token") != "" || work.last.Password.Len() != 0 {
					t.Fatal("localized projection changed classification, retry or custody", selected, w.Code, body)
				}
				for _, private := range []string{"private", "person@", "synthetic-password", "Original-Custody_001", "foreign-tenant"} {
					if strings.Contains(w.Body.String(), private) {
						t.Fatal("localized error disclosed private input, diagnostic or foreign recovery")
					}
				}
				if selected {
					if body["message"] != "fi: "+scenario.code || w.Header().Get("Content-Language") != "fi" {
						t.Fatal("missing safe canonical translation", body, w.Header())
					}
					delete(body, "message")
					if !reflect.DeepEqual(original, body) {
						t.Fatal("localization changed original scoped command metadata", original, body)
					}
				} else {
					if _, exists := body["message"]; exists || w.Header().Get("Content-Language") != "" || slices.Contains(w.Header().Values("Vary"), "Accept-Language") {
						t.Fatal("unselected signup acquired localization")
					}
					original = body
				}
			}
		})
	}
}

func TestSignupLocalizationSuccessRemainsCredentialFree(t *testing.T) {
	f, c, work, device := newSignup(t)
	localization := signupLocalization(t)
	handler, _ := signupLocalizedDocument(t, c, &localization)
	r := signupRequest(f, device)
	r.Header.Set("Accept-Language", "fi")
	w := signupRecorder(handler, r)
	var body map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if w.Code != 200 || body["verificationRequired"] != true || body["commitOutcome"] != "committed" || body["recovery"] == nil || body["commandID"] == nil || work.calls != 1 || work.last.Password.Len() != 0 {
		t.Fatal("localization changed neutral signup acknowledgement", w.Code, body)
	}
	if body["message"] != nil || body["error"] != nil || body["sessionID"] != nil || w.Header().Get("Content-Language") != "" || slices.Contains(w.Header().Values("Vary"), "Accept-Language") || w.Header().Get("Set-Cookie") != "" || w.Header().Get("X-CSRF-Token") != "" {
		t.Fatal("successful signup acquired a localized error or credentials")
	}
}

func TestSignupLocalizationLeavesOuterRouterRejectionUnchanged(t *testing.T) {
	f, c, work, device := newSignup(t)
	feature, err := passwordhttp.NewSignupFeatureWithLocalization(c, signupLocalization(t))
	if err != nil {
		t.Fatal(err)
	}
	operations, err := identityhttp.NewOperationDescriptors(identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
	if err != nil {
		t.Fatal(err)
	}
	handler, _, err := identityhttp.NewRouter(identityhttp.TransportPolicy{
		Network: c.Network, HandlerTimeout: c.MaximumDuration,
		Document: identityhttp.DocumentConfig{Title: "Signup", Version: "1"},
	}, operations, nil)
	if err != nil {
		t.Fatal(err)
	}
	r := signupRequest(f, device)
	r.Header.Set("Origin", "https://foreign.test")
	r.Header.Set("Accept-Language", "fi")
	w := signupRecorder(handler, r)
	if w.Code != 403 || w.Body.String() != "identity.http.origin_denied\n" || w.Header().Get("Content-Language") != "" || slices.Contains(w.Header().Values("Vary"), "Accept-Language") || work.calls != 0 || work.reads != 0 || f.rate.calls != 0 {
		t.Fatal("signup localization replaced the prior outer-router denial", w.Code, w.Body.String(), w.Header())
	}
}

func TestSignupLocalizationDoesNotSelectUsernameErrors(t *testing.T) {
	f, c, work, device := newSignup(t)
	feature, err := passwordhttp.NewUsernameFeature(passwordhttp.UsernameFeatureConfig{Signup: &c})
	if err != nil {
		t.Fatal(err)
	}
	handler, err := identityhttp.NewSelectedHandler(identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
	if err != nil {
		t.Fatal(err)
	}
	r := signupRequest(f, device)
	r.URL.Path, r.RequestURI = "/v1/username/signup", "/v1/username/signup"
	r.Header.Set("Accept-Language", "fi")
	r.Header.Del("Idempotency-Key")
	w := signupRecorder(handler, r)
	var body map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if w.Code != 400 || body["error"] != "invalid_request" || body["message"] != nil || w.Header().Get("Content-Language") != "" || slices.Contains(w.Header().Values("Vary"), "Accept-Language") || work.calls != 0 {
		t.Fatal("username signup acquired email signup localization", w.Code, body, w.Header())
	}
}

func TestSignupLocalizationReportsFallbackLocaleAndEscapesJSON(t *testing.T) {
	for _, oversized := range []bool{false, true} {
		t.Run(strconv.FormatBool(oversized), func(t *testing.T) {
			f, c, work, device := newSignup(t)
			work.result.Outcome = identity.CommitOutcomeNotCommitted
			work.result.VerificationRequired = false
			localization := signupLocalization(t)
			message := `<public> & "quoted"`
			for i := range localization.Catalogs[0].Messages {
				localization.Catalogs[0].Messages[i].Template = message
			}
			localization.Catalogs[1].Messages = localization.Catalogs[1].Messages[:1]
			if oversized {
				for i := range localization.Catalogs[0].Messages {
					localization.Catalogs[0].Messages[i].Template = strings.Repeat("<", 8192)
				}
			}
			handler, _ := signupLocalizedDocument(t, c, &localization)
			r := signupRequest(f, device)
			r.Header.Set("Accept-Language", "fi")
			w := signupRecorder(handler, r)
			var body map[string]any
			if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
				t.Fatal(err)
			}
			if w.Code != 403 || body["error"] != "denied" || body["commitOutcome"] != "not_committed" {
				t.Fatal("rendering changed machine denial", w.Code, body)
			}
			if oversized {
				if body["message"] != nil || w.Header().Get("Content-Language") != "" {
					t.Fatal("oversized escaped response did not preserve machine-only denial", body, w.Header())
				}
			} else if body["message"] != message || w.Header().Get("Content-Language") != "en" || strings.Contains(w.Body.String(), "<public>") {
				t.Fatal("fallback language or final JSON escaping changed", body, w.Header())
			}
		})
	}
}

func TestSignupLocalizationRequiresEveryParameterFreeDefaultMessage(t *testing.T) {
	_, c, _, _ := newSignup(t)
	baseline := signupLocalization(t)
	for _, message := range baseline.Catalogs[0].Messages {
		t.Run(string(message.ID), func(t *testing.T) {
			config := signupLocalization(t)
			var messages []i18n.Message
			for _, candidate := range config.Catalogs[0].Messages {
				if candidate.ID != message.ID {
					messages = append(messages, candidate)
				}
			}
			config.Catalogs[0].Messages = messages
			if _, err := passwordhttp.NewSignupFeatureWithLocalization(c, config); !errors.Is(err, identityhttp.ErrInvalidInput) {
				t.Fatal("missing required default translation accepted", err)
			}
		})
	}
	for _, mutate := range []func(*passwordhttp.SignupLocalizationConfig){
		func(c *passwordhttp.SignupLocalizationConfig) { c.DefaultLocale = "EN" },
		func(c *passwordhttp.SignupLocalizationConfig) { c.DefaultLocale = "de" },
		func(c *passwordhttp.SignupLocalizationConfig) { c.Catalogs = nil },
		func(c *passwordhttp.SignupLocalizationConfig) {
			for i := range c.Catalogs {
				c.Catalogs[i].Messages[0].Template = `{{value "detail" "plain-text"}}`
				c.Catalogs[i].Messages[0].Placeholders = []i18n.ParameterSpec{{Name: "detail", Kind: identity.AttributeString, Context: i18n.ParameterPlainText}}
			}
		},
	} {
		config := signupLocalization(t)
		mutate(&config)
		if _, err := passwordhttp.NewSignupFeatureWithLocalization(c, config); !errors.Is(err, identityhttp.ErrInvalidInput) {
			t.Fatal("invalid localization configuration accepted", err)
		}
	}
}

func TestSignupLocalizationWireMatchesSelectedErrorOnly(t *testing.T) {
	for _, selected := range []bool{false, true} {
		t.Run(strconv.FormatBool(selected), func(t *testing.T) {
			f, c, work, device := newSignup(t)
			work.result.Outcome = identity.CommitOutcomeNotCommitted
			work.result.VerificationRequired = false
			var localization *passwordhttp.SignupLocalizationConfig
			if selected {
				config := signupLocalization(t)
				localization = &config
			}
			handler, document := signupLocalizedDocument(t, c, localization)
			r := signupRequest(f, device)
			r.Header.Set("Accept-Language", "fi")
			w := signupRecorder(handler, r)
			parsed, err := openapi.ParseJSON(context.Background(), bytes.NewReader(document), parse.DefaultLimits())
			if err != nil {
				t.Fatal(err)
			}
			for _, status := range []string{"200", "403"} {
				node := parsed.Raw()
				for _, key := range []string{"paths", "/v1/password/signup", "post", "responses", status, "content", "application/json", "schema"} {
					var ok bool
					node, ok = node.Lookup(key)
					if !ok {
						t.Fatal("missing selected wire schema", key)
					}
				}
				body := w.Body.Bytes()
				if status == "200" {
					body = []byte(`{"verificationRequired":true,"commandID":"AQEBAQEBAQEBAQEBAQEBAQ","commitOutcome":"committed","recovery":{"commandID":"AQEBAQEBAQEBAQEBAQEBAQ","tenantID":"tenant-a","flowID":"AQEBAQEBAQEBAQEBAQEBAQ","actorID":"public-entry","actorKind":"service-account"},"replayed":false}`)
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
					wantValid := !withMessage || selected && status == "403"
					if err != nil || report.Valid() != wantValid {
						t.Fatal("wire must restrict optional localization to selected errors", status, withMessage, err)
					}
				}
			}
			var wire struct {
				Paths map[string]map[string]struct {
					Parameters []struct{ Name string }
					Responses  map[string]struct{ Headers map[string]json.RawMessage }
				}
			}
			if err := json.Unmarshal(document, &wire); err != nil {
				t.Fatal(err)
			}
			operation := wire.Paths["/v1/password/signup"]["post"]
			foundLanguage := false
			for _, parameter := range operation.Parameters {
				foundLanguage = foundLanguage || parameter.Name == "Accept-Language"
			}
			if foundLanguage != selected || (operation.Responses["403"].Headers["Content-Language"] != nil) != selected || (operation.Responses["403"].Headers["Vary"] != nil) != selected || operation.Responses["200"].Headers["Content-Language"] != nil {
				t.Fatal("wire localization metadata disagrees with selected error response")
			}
		})
	}
}
