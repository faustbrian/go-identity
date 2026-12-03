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

	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	passwordhttp "github.com/faustbrian/go-identity/http/password"
	"github.com/faustbrian/go-identity/i18n"
	"github.com/faustbrian/go-identity/password"
	openapi "github.com/faustbrian/go-openapi/v2"
	"github.com/faustbrian/go-openapi/v2/parse"
	"github.com/faustbrian/go-openapi/v2/validate"
)

func resetCompleteLocalization(t *testing.T) passwordhttp.ResetCompleteLocalizationConfig {
	t.Helper()
	config := passwordhttp.ResetCompleteLocalizationConfig{DefaultLocale: "en"}
	for _, locale := range []string{"en", "fi"} {
		var messages []i18n.Message
		for _, code := range []string{"invalid_request", "origin_denied", "https_required", "not_found", "method_not_allowed", "misdirected_request", "rate_limited", "rate_limiter_unavailable", "denied", "unavailable", "conflict", "in_progress"} {
			messages = append(messages, i18n.Message{ID: i18n.MessageID("identity.password.reset-complete." + code), Template: locale + ": " + code})
		}
		catalog, err := i18n.NewCatalog(locale, messages)
		if err != nil {
			t.Fatal(err)
		}
		config.Catalogs = append(config.Catalogs, catalog)
	}
	return config
}

func newLocalizedResetComplete(t *testing.T) (*changeFixture, passwordhttp.ResetCompleteConfig, *resetCompleteWork, *http.Request) {
	t.Helper()
	f, signup, _, device := newSignup(t)
	rate, err := identityhttp.NewChallengeVerificationRateLimiter(identityhttp.ChallengeVerificationRateConfig{Shared: f.rate, Namespace: "reset-localized", Now: f.clock.Now, Key: [32]byte{8}, MaximumDuration: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { rate.Close() })
	work := &resetCompleteWork{t: t, base: f}
	signer, err := capability.NewHMACSHA256Signer("synthetic", []byte(strings.Repeat("x", 32)))
	if err != nil {
		t.Fatal(err)
	}
	now := f.clock.Now()
	token, err := capability.Issue(context.Background(), capability.Payload{Version: 1, Issuer: "https://tenant.example", Audiences: []string{"reset"}, Subject: "original-user", Tenant: "tenant-a", Resource: "identity.password/original-credential", Operation: "identity.password.reset-complete", ID: "original-grant", IssuedAt: now, NotBefore: now, ExpiresAt: now.Add(time.Hour), MaxUses: 1}, signer, capability.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	c := passwordhttp.ResetCompleteConfig{Network: signup.Network, Service: work, Rate: rate, Origin: signup.Origin, Device: signup.Device, ActorID: signup.ActorID, PolicyRevision: signup.PolicyRevision, Now: signup.Now, MaximumDuration: signup.MaximumDuration}
	r := signupRequest(f, device)
	r.URL.Path, r.RequestURI = "/v1/password/reset-complete", "/v1/password/reset-complete"
	r.Header.Del("Idempotency-Key")
	r.Body = signupBody(r, `{"commandID":"AQEBAQEBAQEBAQEBAQEBAQ","token":"`+token+`","newPassword":" replacement-password "}`)
	return f, c, work, r
}

func resetCompleteLocalizedDocument(t *testing.T, c passwordhttp.ResetCompleteConfig) (http.Handler, []byte) {
	t.Helper()
	feature, err := passwordhttp.NewFeature(passwordhttp.FeatureConfig{ResetComplete: &c})
	if err != nil {
		t.Fatal(err)
	}
	handler, document, err := identityhttp.NewDocumentedHandler(context.Background(), identityhttp.DocumentConfig{Title: "Reset complete", Version: "1"}, identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
	if err != nil {
		t.Fatal(err)
	}
	return handler, document.JSON()
}

func TestResetCompleteLocalizationNegotiatesBoundedHeaderAndFreezesCatalogs(t *testing.T) {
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
			f, c, work, r := newLocalizedResetComplete(t)
			work.noReceipt, work.err = true, password.ErrInvalidReset
			config := resetCompleteLocalization(t)
			c.Localization = &config
			handler, _ := resetCompleteLocalizedDocument(t, c)
			for i := range config.Catalogs {
				for j := range config.Catalogs[i].Messages {
					config.Catalogs[i].Messages[j].Template = "changed after construction"
				}
			}
			config.DefaultLocale = "fi"
			r.AddCookie(&http.Cookie{Name: "locale", Value: "fi"})
			for _, language := range tc.languages {
				r.Header.Add("Accept-Language", language)
			}
			w := signupRecorder(handler, r)
			var body map[string]any
			if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
				t.Fatal(err)
			}
			message, exists := body["message"]
			if w.Code != 403 || body["error"] != "denied" || body["commitOutcome"] != "unknown" || body["commandID"] != "AQEBAQEBAQEBAQEBAQEBAQ" || body["recovery"] == nil || body["completed"] != false || body["sessionsRevoked"] != false || w.Header().Get("Content-Language") != tc.locale || !slices.Contains(w.Header().Values("Vary"), "Accept-Language") {
				t.Fatal("localization changed native denial or original history", w.Code, body, w.Header())
			}
			if tc.locale == "" && exists || tc.locale != "" && message != tc.locale+": denied" {
				t.Fatal("wrong translation or machine-only fallback", body)
			}
			if work.calls != 1 || work.reads != 1 || f.rate.calls != 2 || work.last.NewPassword.Len() != 0 || work.last.Token.ValidateBounds(32, 4096) == nil || w.Header().Get("Set-Cookie") != "" || w.Header().Get("X-CSRF-Token") != "" || w.Header().Get("Cache-Control") != "no-store" {
				t.Fatal("localization changed admission or credential custody")
			}
		})
	}
}

func TestResetCompleteLocalizationPreservesNativeErrorEnvelope(t *testing.T) {
	for _, scenario := range []struct {
		name   string
		status int
		code   string
		retry  string
	}{
		{"invalid-request", 400, "invalid_request", ""},
		{"origin", 403, "origin_denied", ""},
		{"path", 404, "not_found", ""},
		{"method", 405, "method_not_allowed", ""},
		{"rate-outage", 503, "rate_limiter_unavailable", ""},
		{"source-denied", 403, "denied", ""},
		{"source-outage", 503, "unavailable", ""},
		{"native-denied", 403, "denied", ""},
		{"native-error", 503, "unavailable", ""},
		{"unknown", 503, "unavailable", ""},
		{"conflict", 409, "conflict", ""},
		{"foreign-conflict", 503, "unavailable", ""},
		{"in-progress", 409, "in_progress", "1"},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			var original map[string]any
			for _, selected := range []bool{false, true} {
				f, c, work, r := newLocalizedResetComplete(t)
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
				case "rate-outage":
					f.rate.fail = true
				case "source-denied":
					work.sourceErr = identity.ForbiddenError{}
				case "source-outage":
					work.sourceErr = errors.New("private provider diagnostic")
				case "native-denied":
					work.noReceipt, work.err = true, password.ErrInvalidReset
				case "native-error":
					work.err = errors.New("private account diagnostic")
				case "unknown":
					work.outcome = identity.CommitOutcomeUnknown
				case "conflict":
					work.outcome = identity.CommitOutcomeConflict
					work.err = identity.ConflictError{CommandID: "AQEBAQEBAQEBAQEBAQEBAQ"}
				case "foreign-conflict":
					work.outcome = identity.CommitOutcomeConflict
					work.err = identity.ConflictError{CommandID: "AgICAgICAgICAgICAgICAg"}
				case "in-progress":
					work.outcome = identity.CommitOutcomeInProgress
				}
				if selected {
					config := resetCompleteLocalization(t)
					c.Localization = &config
				}
				handler, err := passwordhttp.NewResetCompleteHandler(c)
				if err != nil {
					t.Fatal(err)
				}
				w := signupRecorder(handler, r)
				var body map[string]any
				if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
					t.Fatal(err)
				}
				if w.Code != scenario.status || body["error"] != scenario.code || w.Header().Get("Retry-After") != scenario.retry || w.Header().Get("Set-Cookie") != "" || w.Header().Get("X-CSRF-Token") != "" || work.last.NewPassword.Len() != 0 || body["credentialVersion"] != nil || body["completed"] != false || body["sessionsRevoked"] != false {
					t.Fatal("localized projection changed native classification or custody", w.Code, body, w.Header())
				}
				for _, private := range []string{"private", "replacement-password", "AgICAgICAgICAgICAgICAg"} {
					if strings.Contains(w.Body.String(), private) {
						t.Fatal("localized response disclosed private diagnostic or custody")
					}
				}
				if selected {
					if body["message"] != "fi: "+scenario.code || w.Header().Get("Content-Language") != "fi" {
						t.Fatal("missing public translation", body, w.Header())
					}
					delete(body, "message")
					if !reflect.DeepEqual(original, body) {
						t.Fatal("localization replaced original command history", original, body)
					}
				} else {
					if body["message"] != nil || w.Header().Get("Content-Language") != "" || slices.Contains(w.Header().Values("Vary"), "Accept-Language") {
						t.Fatal("unselected reset acquired localization")
					}
					original = body
				}
			}
		})
	}
}

func TestResetCompleteLocalizationSuccessBytesAndRouterDenialsStayUnchanged(t *testing.T) {
	var original []byte
	for _, selected := range []bool{false, true} {
		_, c, work, r := newLocalizedResetComplete(t)
		if selected {
			config := resetCompleteLocalization(t)
			c.Localization = &config
		}
		handler, _ := resetCompleteLocalizedDocument(t, c)
		r.Header.Set("Accept-Language", "fi")
		w := signupRecorder(handler, r)
		if w.Code != 200 || w.Header().Get("Content-Language") != "" || slices.Contains(w.Header().Values("Vary"), "Accept-Language") || work.calls != 1 || work.last.NewPassword.Len() != 0 || work.last.Token.ValidateBounds(32, 4096) == nil {
			t.Fatal("successful completion acquired localization or retained custody", w.Code, w.Body.String())
		}
		if selected && !bytes.Equal(original, w.Body.Bytes()) {
			t.Fatal("selected success changed existing payload bytes")
		}
		original = bytes.Clone(w.Body.Bytes())
	}
	_, c, work, r := newLocalizedResetComplete(t)
	config := resetCompleteLocalization(t)
	c.Localization = &config
	feature, err := passwordhttp.NewFeature(passwordhttp.FeatureConfig{ResetComplete: &c})
	if err != nil {
		t.Fatal(err)
	}
	operations, err := identityhttp.NewOperationDescriptors(identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
	if err != nil {
		t.Fatal(err)
	}
	handler, _, err := identityhttp.NewRouter(identityhttp.TransportPolicy{Network: c.Network, HandlerTimeout: c.MaximumDuration, Document: identityhttp.DocumentConfig{Title: "Reset", Version: "1"}}, operations, nil)
	if err != nil {
		t.Fatal(err)
	}
	r.Header.Set("Origin", "https://foreign.test")
	r.Header.Set("Accept-Language", "fi")
	w := signupRecorder(handler, r)
	if w.Code != 403 || w.Body.String() != "identity.http.origin_denied\n" || w.Header().Get("Content-Language") != "" || slices.Contains(w.Header().Values("Vary"), "Accept-Language") || work.calls != 0 || work.reads != 0 {
		t.Fatal("localization changed shared-router plaintext denial", w.Code, w.Body.String(), w.Header())
	}
}

func TestResetCompleteLocalizationCancellationFallbackAndFinalJSONBound(t *testing.T) {
	for _, mode := range []string{"fallback", "oversized", "canceled"} {
		t.Run(mode, func(t *testing.T) {
			_, c, work, r := newLocalizedResetComplete(t)
			work.noReceipt, work.err = true, password.ErrInvalidReset
			config := resetCompleteLocalization(t)
			message := `<public> & "quoted"`
			if mode == "oversized" {
				message = strings.Repeat("<", 8192)
			}
			for i := range config.Catalogs[0].Messages {
				config.Catalogs[0].Messages[i].Template = message
			}
			config.Catalogs[1].Messages = config.Catalogs[1].Messages[:1]
			c.Localization = &config
			handler, _ := resetCompleteLocalizedDocument(t, c)
			r.Header.Set("Accept-Language", "fi")
			if mode == "canceled" {
				ctx, cancel := context.WithCancel(r.Context())
				cancel()
				r = r.WithContext(ctx)
			}
			w := signupRecorder(handler, r)
			var body map[string]any
			if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
				t.Fatal(err)
			}
			if mode == "canceled" {
				if w.Code != 503 || body["error"] != "unavailable" || work.calls != 0 || work.reads != 0 || body["message"] != nil || w.Header().Get("Content-Language") != "" {
					t.Fatal("canceled operation localized or entered native work", w.Code, body)
				}
			} else if w.Code != 403 || body["error"] != "denied" || body["commitOutcome"] != "unknown" {
				t.Fatal("rendering changed original denial", w.Code, body)
			} else if mode == "oversized" {
				if body["message"] != nil || w.Header().Get("Content-Language") != "" || w.Body.Len() > 16384 {
					t.Fatal("oversized final JSON did not fall back to bounded machine-only error")
				}
			} else if body["message"] != message || w.Header().Get("Content-Language") != "en" || strings.Contains(w.Body.String(), "<public>") {
				t.Fatal("fallback language or JSON escaping changed", body, w.Header())
			}
		})
	}
}

func TestResetCompleteLocalizationRequiresCompleteParameterFreeDefault(t *testing.T) {
	_, c, _, _ := newLocalizedResetComplete(t)
	baseline := resetCompleteLocalization(t)
	for _, missing := range baseline.Catalogs[0].Messages {
		t.Run(string(missing.ID), func(t *testing.T) {
			config := resetCompleteLocalization(t)
			config.Catalogs[0].Messages = slices.DeleteFunc(config.Catalogs[0].Messages, func(m i18n.Message) bool { return m.ID == missing.ID })
			c.Localization = &config
			if _, err := passwordhttp.NewFeature(passwordhttp.FeatureConfig{ResetComplete: &c}); !errors.Is(err, identityhttp.ErrInvalidInput) {
				t.Fatal("missing default message accepted", err)
			}
		})
	}
	for _, mutate := range []func(*passwordhttp.ResetCompleteLocalizationConfig){
		func(c *passwordhttp.ResetCompleteLocalizationConfig) { c.DefaultLocale = "EN" },
		func(c *passwordhttp.ResetCompleteLocalizationConfig) { c.DefaultLocale = "de" },
		func(c *passwordhttp.ResetCompleteLocalizationConfig) { c.Catalogs = nil },
		func(c *passwordhttp.ResetCompleteLocalizationConfig) {
			for i := range c.Catalogs {
				c.Catalogs[i].Messages[0].Template = `{{value "detail" "plain-text"}}`
				c.Catalogs[i].Messages[0].Placeholders = []i18n.ParameterSpec{{Name: "detail", Kind: identity.AttributeString, Context: i18n.ParameterPlainText}}
			}
		},
	} {
		config := resetCompleteLocalization(t)
		mutate(&config)
		c.Localization = &config
		if _, err := passwordhttp.NewResetCompleteHandler(c); !errors.Is(err, identityhttp.ErrInvalidInput) {
			t.Fatal("invalid localization configuration accepted", err)
		}
	}
}

func TestResetCompleteLocalizationWireRestrictsMessageAndHeadersToSelectedErrors(t *testing.T) {
	for _, selected := range []bool{false, true} {
		t.Run(strconv.FormatBool(selected), func(t *testing.T) {
			_, c, work, r := newLocalizedResetComplete(t)
			work.noReceipt, work.err = true, password.ErrInvalidReset
			if selected {
				config := resetCompleteLocalization(t)
				c.Localization = &config
			}
			handler, document := resetCompleteLocalizedDocument(t, c)
			r.Header.Set("Accept-Language", "fi")
			w := signupRecorder(handler, r)
			parsed, err := openapi.ParseJSON(context.Background(), bytes.NewReader(document), parse.DefaultLimits())
			if err != nil {
				t.Fatal(err)
			}
			for _, status := range []string{"200", "403"} {
				node := parsed.Raw()
				for _, key := range []string{"paths", "/v1/password/reset-complete", "post", "responses", status, "content", "application/json", "schema"} {
					var ok bool
					node, ok = node.Lookup(key)
					if !ok {
						t.Fatal("missing reset-complete wire schema", key)
					}
				}
				body := w.Body.Bytes()
				if status == "200" {
					body = []byte(`{"completed":true,"commitOutcome":"committed","commandID":"AQEBAQEBAQEBAQEBAQEBAQ","credentialVersion":2,"sessionsRevoked":true,"recovery":{"tenantID":"tenant-a","userID":"original-user","credentialID":"original-credential","actorID":"public-entry","actorKind":"service-account"}}`)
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
					want := !withMessage || selected && status == "403"
					if err != nil || report.Valid() != want {
						t.Fatal("wire accepted message outside selected error or rejected native envelope", status, withMessage, err)
					}
				}
			}
			var wire struct {
				Paths map[string]map[string]struct {
					Parameters []struct{ Name string }
					Responses  map[string]struct {
						Headers map[string]json.RawMessage
						Content map[string]json.RawMessage
					}
				}
			}
			if err := json.Unmarshal(document, &wire); err != nil {
				t.Fatal(err)
			}
			operation := wire.Paths["/v1/password/reset-complete"]["post"]
			language := false
			for _, parameter := range operation.Parameters {
				language = language || parameter.Name == "Accept-Language"
			}
			if language != selected || operation.Responses["200"].Headers["Content-Language"] != nil || operation.Responses["200"].Headers["Vary"] != nil || operation.Responses["408"].Headers["Content-Language"] != nil || operation.Responses["408"].Content["application/json"] != nil {
				t.Fatal("localization metadata escaped selected JSON errors")
			}
			for _, status := range []string{"400", "403", "404", "405", "409", "421", "429", "503"} {
				if (operation.Responses[status].Headers["Content-Language"] != nil) != selected || (operation.Responses[status].Headers["Vary"] != nil) != selected {
					t.Fatal("wire header selection disagrees with error localization", status)
				}
			}
			for _, status := range []string{"409", "429"} {
				if operation.Responses[status].Headers["Retry-After"] == nil {
					t.Fatal("localized wire lost existing retry header", status)
				}
			}
		})
	}
}
