package otphttp_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	otphttp "github.com/faustbrian/go-identity/http/otp"
	"github.com/faustbrian/go-identity/i18n"
	openapi "github.com/faustbrian/go-openapi/v2"
	"github.com/faustbrian/go-openapi/v2/parse"
	"github.com/faustbrian/go-openapi/v2/validate"
)

func sendLocalization(t *testing.T) otphttp.SendLocalizationConfig {
	t.Helper()
	config := otphttp.SendLocalizationConfig{DefaultLocale: "en"}
	for _, locale := range []string{"en", "fi"} {
		var messages []i18n.Message
		for _, code := range []string{"invalid_request", "origin_denied", "https_required", "not_found", "method_not_allowed", "misdirected_request", "rate_limited", "unavailable", "conflict", "in_progress", "rejected", "denied"} {
			messages = append(messages, i18n.Message{ID: i18n.MessageID("identity.otp.send." + code), Template: locale + ": " + code})
		}
		catalog, err := i18n.NewCatalog(locale, messages)
		if err != nil {
			t.Fatal(err)
		}
		config.Catalogs = append(config.Catalogs, catalog)
	}
	return config
}

func TestSendLocalizationNegotiatesBoundedHeaderOnly(t *testing.T) {
	for _, tc := range []struct {
		name      string
		languages []string
		locale    string
	}{
		{"region", []string{"fi-FI,en;q=0.5"}, "fi"},
		{"default", nil, "en"},
		{"unsupported", []string{"de"}, "en"},
		{"malformed", []string{"fi;q=broken"}, "en"},
		{"duplicate-fields", []string{"fi", "en"}, "en"},
		{"duplicate-ranges", []string{"fi,FI;q=0.5"}, "en"},
		{"oversized", []string{strings.Repeat("x", 4097)}, "en"},
		{"excluded", []string{"*;q=0"}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, owner, r := sendFixture(t)
			owner.result.Outcome = identity.CommitOutcomeUnknown
			owner.err = errors.New("private destination/code diagnostic")
			config := sendLocalization(t)
			h, err := otphttp.NewEmailSigninSendHandlerWithLocalization(c, config)
			if err != nil {
				t.Fatal(err)
			}
			for i := range config.Catalogs {
				for j := range config.Catalogs[i].Messages {
					config.Catalogs[i].Messages[j].Template = "changed"
				}
			}
			r.AddCookie(&http.Cookie{Name: "locale", Value: "fi"})
			for _, value := range tc.languages {
				r.Header.Add("Accept-Language", value)
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			var out map[string]any
			if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
				t.Fatal(err)
			}
			if w.Code != http.StatusServiceUnavailable || out["accepted"] != false || out["error"] != "unavailable" || out["commitOutcome"] != "unknown" || out["commandID"] != string(owner.result.CommandID) || w.Header().Get("Content-Language") != tc.locale || !slices.Contains(w.Header().Values("Vary"), "Accept-Language") {
				t.Fatal("locale changed native failure", w.Code, out, w.Header())
			}
			if tc.locale == "" && out["message"] != nil || tc.locale != "" && out["message"] != tc.locale+": unavailable" {
				t.Fatal("incorrect public message", out)
			}
			if owner.calls != 1 || strings.Contains(w.Body.String(), "private") || strings.Contains(w.Body.String(), "user@") || strings.Contains(w.Body.String(), "AQEBAQEBAQEBAQEBAQEBAQ") || w.Header().Get("Set-Cookie") != "" || w.Header().Get("X-CSRF-Token") != "" || w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("X-Content-Type-Options") != "nosniff" {
				t.Fatal("localization changed disclosure or Send admission")
			}
		})
	}
}

func TestSendLocalizationPreservesStatusHeadersAndAttemptMetadata(t *testing.T) {
	for _, mode := range []string{"input", "origin", "host", "method", "path", "not-committed", "unknown", "committed-error", "conflict", "in-progress"} {
		t.Run(mode, func(t *testing.T) {
			c, owner, template := sendFixture(t)
			var baseline map[string]any
			var baselineHeaders http.Header
			var baselineStatus int
			for _, selected := range []bool{false, true} {
				r := template.Clone(t.Context())
				r.Body = io.NopCloser(strings.NewReader(`{"flowID":"AQEBAQEBAQEBAQEBAQEBAQ","email":"user@faß.de"}`))
				r.Header.Set("Accept-Language", "fi")
				switch mode {
				case "input":
					r.URL.RawQuery = "extra=value"
				case "origin":
					r.Header.Set("Origin", "https://foreign.example")
				case "host":
					r.Host = "foreign.example"
				case "method":
					r.Method = http.MethodGet
				case "path":
					r.URL.Path = "/wrong"
				case "not-committed":
					owner.result.Outcome = identity.CommitOutcomeNotCommitted
				case "unknown":
					owner.result.Outcome = identity.CommitOutcomeUnknown
				case "committed-error":
					owner.err = errors.New("private native diagnostic")
				case "conflict":
					owner.result.Outcome = identity.CommitOutcomeConflict
				case "in-progress":
					owner.result.Outcome, owner.result.RetryAfter = identity.CommitOutcomeInProgress, 2*time.Second
				}
				var observed otphttp.SendResponse
				var attempted bool
				middleware := []identityhttp.MiddlewareDescriptor{hook(identityhttp.MiddlewareAfterHandler, func(w http.ResponseWriter, r *http.Request, next http.Handler) {
					next.ServeHTTP(w, r)
					if state, ok := identityhttp.PipelineValue[otphttp.SendState](r); ok {
						observed, attempted = state.Attempt()
					}
				})}
				var h http.Handler
				var err error
				if selected {
					h, err = otphttp.NewEmailSigninSendHandlerWithLocalizationAndMiddleware(c, sendLocalization(t), middleware)
				} else {
					h, err = otphttp.NewEmailSigninSendHandlerWithMiddleware(c, middleware)
				}
				if err != nil {
					t.Fatal(err)
				}
				w := httptest.NewRecorder()
				h.ServeHTTP(w, r)
				var out map[string]any
				if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
					t.Fatal(err)
				}
				if selected {
					if out["message"] != "fi: "+out["error"].(string) || w.Header().Get("Content-Language") != "fi" {
						t.Fatal("missing localized public classification", out)
					}
					delete(out, "message")
					if baselineStatus != w.Code || !reflect.DeepEqual(baseline, out) {
						t.Fatal("machine envelope changed", baseline, out)
					}
					for _, header := range []string{"Allow", "Retry-After", "Cache-Control", "Content-Type", "X-Content-Type-Options"} {
						if w.Header().Get(header) != baselineHeaders.Get(header) {
							t.Fatal("problem header changed", header)
						}
					}
				} else {
					if out["message"] != nil || w.Header().Get("Content-Language") != "" {
						t.Fatal("default handler was localized")
					}
					baseline, baselineHeaders, baselineStatus = out, w.Header().Clone(), w.Code
				}
				if attempted {
					var wire otphttp.SendResponse
					if err := json.Unmarshal(w.Body.Bytes(), &wire); err != nil || wire != observed {
						t.Fatal("localized write changed attempted state", wire, observed)
					}
				}
				if w.Code < http.StatusBadRequest || w.Header().Get("Set-Cookie") != "" || w.Header().Get("X-CSRF-Token") != "" || strings.Contains(w.Body.String(), "private") {
					t.Fatal("error emitted credentials or diagnostics")
				}
			}
		})
	}
}

func TestSendLocalizationSuccessRateAndCancellation(t *testing.T) {
	c, owner, template := sendFixture(t)
	h, err := otphttp.NewEmailSigninSendHandlerWithLocalization(c, sendLocalization(t))
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 6; i++ {
		r := template.Clone(t.Context())
		r.Body = io.NopCloser(strings.NewReader(`{"flowID":"AQEBAQEBAQEBAQEBAQEBAQ","email":"user@faß.de"}`))
		r.Header.Set("Accept-Language", "fi")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		var out map[string]any
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		if i < 5 {
			if w.Code != http.StatusAccepted || out["accepted"] != true || out["message"] != nil || w.Header().Get("Content-Language") != "" || w.Header().Get("Vary") != "" {
				t.Fatal("success acquired localization", w.Code, out)
			}
		} else if w.Code != http.StatusTooManyRequests || out["message"] != "fi: rate_limited" || out["error"] != "rate_limited" || w.Header().Get("Retry-After") == "" || owner.calls != 5 {
			t.Fatal("localized rate denial changed admission", w.Code, out)
		}
	}
	c, owner, r := sendFixture(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	c.Service = cancelSend{owner: owner, cancel: cancel}
	h, err = otphttp.NewEmailSigninSendHandlerWithLocalization(c, sendLocalization(t))
	if err != nil {
		t.Fatal(err)
	}
	r.Header.Set("Accept-Language", "fi")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r.WithContext(ctx))
	var out map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if w.Code != http.StatusServiceUnavailable || out["commitOutcome"] != "committed" || out["commandID"] != string(owner.result.CommandID) || out["message"] != nil || w.Header().Get("Content-Language") != "" || owner.calls != 1 {
		t.Fatal("cancellation changed original result", out)
	}
}

func TestSendLocalizationCatalogAdmissionAndEscapedResponseBound(t *testing.T) {
	c, owner, template := sendFixture(t)
	for _, mutate := range []func(*otphttp.SendLocalizationConfig){
		func(c *otphttp.SendLocalizationConfig) { c.DefaultLocale = "EN" },
		func(c *otphttp.SendLocalizationConfig) { c.DefaultLocale = "de" },
		func(c *otphttp.SendLocalizationConfig) { c.Catalogs = nil },
		func(c *otphttp.SendLocalizationConfig) {
			c.Catalogs[0].Messages[0].Template = `{{value "detail" "plain-text"}}`
			c.Catalogs[0].Messages[0].Placeholders = []i18n.ParameterSpec{{Name: "detail", Kind: identity.AttributeString, Context: i18n.ParameterPlainText}}
		},
	} {
		config := sendLocalization(t)
		mutate(&config)
		if _, err := otphttp.NewEmailSigninSendFeatureWithLocalization(c, config); !errors.Is(err, identityhttp.ErrInvalidInput) {
			t.Fatal("invalid catalog accepted", err)
		}
	}
	for index := range sendLocalization(t).Catalogs[0].Messages {
		config := sendLocalization(t)
		config.Catalogs[0].Messages = append(config.Catalogs[0].Messages[:index], config.Catalogs[0].Messages[index+1:]...)
		if _, err := otphttp.NewEmailSigninSendFeatureWithLocalization(c, config); !errors.Is(err, identityhttp.ErrInvalidInput) {
			t.Fatal("incomplete default catalog accepted", index, err)
		}
	}
	owner.result.Outcome = identity.CommitOutcomeUnknown
	for _, oversized := range []bool{false, true} {
		config := sendLocalization(t)
		message := `<public> & "quoted"`
		if oversized {
			message = strings.Repeat("<", 8192)
		}
		for i := range config.Catalogs[0].Messages {
			config.Catalogs[0].Messages[i].Template = message
		}
		config.Catalogs[1].Messages = config.Catalogs[1].Messages[:1]
		h, err := otphttp.NewEmailSigninSendHandlerWithLocalization(c, config)
		if err != nil {
			t.Fatal(err)
		}
		r := template.Clone(t.Context())
		r.Body = io.NopCloser(strings.NewReader(`{"flowID":"AQEBAQEBAQEBAQEBAQEBAQ","email":"user@faß.de"}`))
		r.Header.Set("Accept-Language", "fi")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		var out map[string]any
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		if w.Code != http.StatusServiceUnavailable || out["error"] != "unavailable" || w.Body.Len() > 16384 {
			t.Fatal("wrong bounded response", out)
		}
		if oversized {
			if out["message"] != nil || w.Header().Get("Content-Language") != "" {
				t.Fatal("oversized JSON must be machine-only")
			}
		} else if out["message"] != message || w.Header().Get("Content-Language") != "en" {
			t.Fatal("incorrect escaping or missing-message fallback", out)
		}
	}
}

func TestSendLocalizationRouterAndWirePreserveSelection(t *testing.T) {
	for _, selected := range []bool{false, true} {
		t.Run(strconv.FormatBool(selected), func(t *testing.T) {
			c, owner, template := sendFixture(t)
			var f identityhttp.Feature
			var err error
			if selected {
				f, err = otphttp.NewEmailSigninSendFeatureWithLocalization(c, sendLocalization(t))
			} else {
				f, err = otphttp.NewEmailSigninSendFeature(c)
			}
			if err != nil {
				t.Fatal(err)
			}
			ops, err := identityhttp.NewOperationDescriptors(identityhttp.FeatureServices{Features: []identityhttp.Feature{f}})
			if err != nil {
				t.Fatal(err)
			}
			h, document, err := identityhttp.NewRouter(identityhttp.TransportPolicy{Network: c.Network, HandlerTimeout: c.MaximumDuration, Document: identityhttp.DocumentConfig{Title: "Identity", Version: "1"}}, ops, []identityhttp.MiddlewareDescriptor{hook(identityhttp.MiddlewareAfterHandler, func(w http.ResponseWriter, r *http.Request, next http.Handler) { next.ServeHTTP(w, r) })})
			if err != nil {
				t.Fatal(err)
			}
			if owner.calls != 0 {
				t.Fatal("construction invoked native owner")
			}
			parsed, err := openapi.ParseJSON(context.Background(), bytes.NewReader(document.JSON()), parse.DefaultLimits())
			if err != nil {
				t.Fatal(err)
			}
			for _, mode := range []string{"failure", "success", "router-origin"} {
				owner.result.Outcome = identity.CommitOutcomeUnknown
				if mode == "success" {
					owner.result.Outcome = identity.CommitOutcomeCommitted
				}
				r := template.Clone(t.Context())
				r.Body = io.NopCloser(strings.NewReader(`{"flowID":"AQEBAQEBAQEBAQEBAQEBAQ","email":"user@faß.de"}`))
				r.Header.Set("Accept-Language", "fi")
				if mode == "router-origin" {
					r.Header.Set("Origin", "https://foreign.example")
				}
				w := httptest.NewRecorder()
				h.ServeHTTP(w, r)
				media, response := "application/json", w.Body.Bytes()
				if mode == "router-origin" {
					media = "text/plain"
					if string(response) != "identity.http.origin_denied\n" || w.Header().Get("Content-Language") != "" {
						t.Fatal("shared router denial changed")
					}
					response, _ = json.Marshal(string(response))
				}
				node := parsed.Raw()
				for _, key := range []string{"paths", "/v1/otp/send", "post", "responses", strconv.Itoa(w.Code), "content", media, "schema"} {
					var ok bool
					node, ok = node.Lookup(key)
					if !ok {
						t.Fatal("missing response schema", key)
					}
				}
				instance, err := parse.JSON(context.Background(), bytes.NewReader(response), parse.DefaultLimits())
				if err != nil {
					t.Fatal(err)
				}
				report, err := validate.SchemaInstance(context.Background(), parsed, node, instance, validate.InstanceOptions{Direction: validate.DirectionResponse})
				if err != nil || !report.Valid() {
					t.Fatal("actual response violates schema", mode, err, report.Diagnostics())
				}
				if media == "application/json" {
					var out map[string]any
					if err := json.Unmarshal(response, &out); err != nil {
						t.Fatal(err)
					}
					if (out["message"] != nil) != (selected && mode == "failure") {
						t.Fatal("router rebinding changed localization", out)
					}
					out["message"] = "public text"
					candidate, _ := json.Marshal(out)
					instance, _ = parse.JSON(context.Background(), bytes.NewReader(candidate), parse.DefaultLimits())
					report, err = validate.SchemaInstance(context.Background(), parsed, node, instance, validate.InstanceOptions{})
					if err != nil || report.Valid() != (selected && mode == "failure") {
						t.Fatal("message must remain confined to selected errors", mode, err)
					}
				}
			}
		})
	}
}
