package otphttp_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	otphttp "github.com/faustbrian/go-identity/http/otp"
	"github.com/faustbrian/go-identity/i18n"
	"github.com/faustbrian/go-identity/otp"
	openapi "github.com/faustbrian/go-openapi/v2"
	"github.com/faustbrian/go-openapi/v2/parse"
	"github.com/faustbrian/go-openapi/v2/validate"
)

func signinLocalization(t *testing.T) otphttp.SigninLocalizationConfig {
	t.Helper()
	config := otphttp.SigninLocalizationConfig{DefaultLocale: "en"}
	for _, locale := range []string{"en", "fi"} {
		var messages []i18n.Message
		for _, code := range []string{"invalid_request", "denied", "origin_denied", "https_required", "not_found", "method_not_allowed", "misdirected_request", "rate_limited", "unavailable", "unknown", "in_progress"} {
			messages = append(messages, i18n.Message{ID: i18n.MessageID("identity.otp.signin." + code), Template: locale + ": " + code})
		}
		catalog, err := i18n.NewCatalog(locale, messages)
		if err != nil {
			t.Fatal(err)
		}
		config.Catalogs = append(config.Catalogs, catalog)
	}
	return config
}

func localizedSigninFeature(t *testing.T, c otphttp.SigninConfig, config *otphttp.SigninLocalizationConfig) identityhttp.Feature {
	t.Helper()
	var feature identityhttp.Feature
	var err error
	if config == nil {
		feature, err = otphttp.NewSigninFeature(c)
	} else {
		feature, err = otphttp.NewSigninFeatureWithLocalization(c, *config)
	}
	if err != nil {
		t.Fatal(err)
	}
	return feature
}

func TestSigninLocalizationNegotiatesOnlyBoundedHeader(t *testing.T) {
	for _, tc := range []struct {
		name      string
		languages []string
		locale    string
	}{
		{"finnish", []string{"fi-FI,en;q=0.5"}, "fi"},
		{"default-ignores-cookie", nil, "en"},
		{"unsupported", []string{"de"}, "en"},
		{"malformed", []string{"fi;q=broken"}, "en"},
		{"duplicate-fields", []string{"fi", "en"}, "en"},
		{"duplicate-ranges", []string{"fi,FI;q=0.5"}, "en"},
		{"oversized", []string{strings.Repeat("x", 4097)}, "en"},
		{"excluded", []string{"*;q=0"}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, owner, body := fixture(t)
			config := signinLocalization(t)
			feature := localizedSigninFeature(t, c, &config)
			for i := range config.Catalogs {
				for j := range config.Catalogs[i].Messages {
					config.Catalogs[i].Messages[j].Template = "changed after construction"
				}
			}
			r := request(body)
			r.AddCookie(&http.Cookie{Name: "locale", Value: "fi"})
			for _, language := range tc.languages {
				r.Header.Add("Accept-Language", language)
			}
			w := httptest.NewRecorder()
			feature.Operations()[0].Handler.ServeHTTP(w, r)
			var out map[string]any
			if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
				t.Fatal(err)
			}
			message, present := out["message"]
			if w.Code != 503 || out["error"] != "unavailable" || out["signedIn"] != false || out["commitOutcome"] != "unknown" || w.Header().Get("Content-Language") != tc.locale || !slices.Contains(w.Header().Values("Vary"), "Accept-Language") {
				t.Fatal("locale changed original failure", w.Code, out, w.Header())
			}
			if tc.locale == "" && present || tc.locale != "" && message != tc.locale+": unavailable" {
				t.Fatal("wrong translation or machine-only failure", out)
			}
			if owner.sources != 1 || owner.attempts != 1 || w.Header().Get("Set-Cookie") != "" || w.Header().Get("X-CSRF-Token") != "" || w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("X-Content-Type-Options") != "nosniff" || strings.Contains(w.Body.String(), "private") || strings.Contains(w.Body.String(), "original@example.invalid") {
				t.Fatal("localization changed admission or disclosed credentials/diagnostics")
			}
		})
	}
}

func TestSigninLocalizationPreservesOriginalErrorAndRecovery(t *testing.T) {
	for _, mode := range []string{"invalid", "origin", "host", "method", "path", "source", "unknown", "committed-error", "replay", "panic"} {
		t.Run(mode, func(t *testing.T) {
			c, owner, body := fixture(t)
			var original map[string]any
			var originalStatus int
			for _, selected := range []bool{false, true} {
				var config *otphttp.SigninLocalizationConfig
				if selected {
					localization := signinLocalization(t)
					config = &localization
				}
				r := request(body)
				r.Header.Set("Accept-Language", "fi")
				switch mode {
				case "invalid":
					r.URL.RawQuery = "extra=value"
				case "origin":
					r.Header.Set("Origin", "https://foreign.example")
				case "host":
					r.Host = "foreign.example"
				case "method":
					r.Method = http.MethodGet
				case "path":
					r.URL.Path = "/wrong"
				case "source":
					owner.sourceErr = errors.New("private source diagnostic")
				}
				if mode == "unknown" || mode == "committed-error" || mode == "replay" {
					// Use one retained native result so only localization differs.
					if !selected {
						var retained otp.SigninResult
						prepared := false
						owner.result = func(_ context.Context, request otp.SigninRequest) (otp.SigninResult, error) {
							if !prepared {
								retained = issuance(t, c, request)
								prepared = true
								if mode == "unknown" {
									retained.Issuance.CommitOutcome = identity.CommitOutcomeUnknown
								}
								if mode == "replay" {
									retained.Issuance.Replayed = true
								}
							}
							if mode == "committed-error" {
								return retained, errors.New("private native diagnostic")
							}
							return retained, nil
						}
					}
				} else if mode == "panic" {
					owner.result = func(context.Context, otp.SigninRequest) (otp.SigninResult, error) { panic("private panic") }
				}
				feature := localizedSigninFeature(t, c, config)
				w := httptest.NewRecorder()
				feature.Operations()[0].Handler.ServeHTTP(w, r)
				var out map[string]any
				if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
					t.Fatal(err)
				}
				if selected {
					if out["message"] != "fi: "+out["error"].(string) || w.Header().Get("Content-Language") != "fi" {
						t.Fatal("missing localized public classification", out)
					}
					delete(out, "message")
					if w.Code != originalStatus || !reflect.DeepEqual(out, original) {
						t.Fatal("localization changed original outcome/recovery", originalStatus, w.Code, original, out)
					}
				} else {
					if out["message"] != nil || w.Header().Get("Content-Language") != "" {
						t.Fatal("default feature gained localization")
					}
					original, originalStatus = out, w.Code
				}
				failed := w.Code >= 400 || mode == "unknown" && w.Code == http.StatusAccepted
				if !failed || w.Header().Get("Set-Cookie") != "" || w.Header().Get("X-CSRF-Token") != "" || strings.Contains(w.Body.String(), "private") {
					t.Fatal("failure delivered credentials/diagnostics")
				}
			}
		})
	}
}

func TestSigninLocalizationPreservesFreshCredentialsAndRealRateDenial(t *testing.T) {
	c, owner, body := fixture(t)
	owner.result = func(_ context.Context, request otp.SigninRequest) (otp.SigninResult, error) {
		return issuance(t, c, request), nil
	}
	config := signinLocalization(t)
	feature := localizedSigninFeature(t, c, &config)
	for i := 0; i < 11; i++ {
		w := httptest.NewRecorder()
		r := request(body)
		r.Header.Set("Accept-Language", "fi")
		feature.Operations()[0].Handler.ServeHTTP(w, r)
		var out map[string]any
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		if i < 10 {
			if w.Code != 200 || out["signedIn"] != true || out["message"] != nil || out["error"] != nil || w.Header().Get("Content-Language") != "" || len(w.Result().Cookies()) != 1 || w.Header().Get("X-CSRF-Token") == "" {
				t.Fatal("success acquired localization or lost fresh credentials", w.Code, out)
			}
		} else if w.Code != 429 || out["error"] != "rate_limited" || out["message"] != "fi: rate_limited" || w.Header().Get("Retry-After") != "60" || w.Header().Get("Set-Cookie") != "" || w.Header().Get("X-CSRF-Token") != "" || owner.attempts != 10 || owner.sources != 11 {
			t.Fatal("localized denial changed original admission", w.Code, out, w.Header())
		}
	}
}

func TestSigninLocalizationCancellationKeepsOriginalOutcomeMachineOnly(t *testing.T) {
	c, owner, body := fixture(t)
	r := request(body)
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	r = r.WithContext(ctx)
	r.Header.Set("Accept-Language", "fi")
	owner.result = func(_ context.Context, request otp.SigninRequest) (otp.SigninResult, error) {
		out := issuance(t, c, request)
		cancel()
		return out, nil
	}
	config := signinLocalization(t)
	feature := localizedSigninFeature(t, c, &config)
	w := httptest.NewRecorder()
	feature.Operations()[0].Handler.ServeHTTP(w, r)
	var out map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if w.Code != 503 || out["error"] != "unavailable" || out["signedIn"] != false || out["commitOutcome"] != "committed" || out["recovery"] == nil || out["message"] != nil || w.Header().Get("Content-Language") != "" || w.Header().Get("Set-Cookie") != "" || w.Header().Get("X-CSRF-Token") != "" || owner.attempts != 1 {
		t.Fatal("cancellation changed original result or delivered credentials/text", w.Code, out)
	}
}

func TestSigninLocalizationValidatesDefaultCatalogAndBoundsFinalJSON(t *testing.T) {
	c, _, body := fixture(t)
	for _, mutate := range []func(*otphttp.SigninLocalizationConfig){
		func(c *otphttp.SigninLocalizationConfig) { c.DefaultLocale = "EN" },
		func(c *otphttp.SigninLocalizationConfig) { c.DefaultLocale = "de" },
		func(c *otphttp.SigninLocalizationConfig) { c.Catalogs = nil },
		func(c *otphttp.SigninLocalizationConfig) {
			c.Catalogs[0].Messages[0].Template = `{{value "detail" "plain-text"}}`
			c.Catalogs[0].Messages[0].Placeholders = []i18n.ParameterSpec{{Name: "detail", Kind: identity.AttributeString, Context: i18n.ParameterPlainText}}
		},
	} {
		config := signinLocalization(t)
		mutate(&config)
		if _, err := otphttp.NewSigninFeatureWithLocalization(c, config); !errors.Is(err, identityhttp.ErrInvalidInput) {
			t.Fatal("invalid catalog admitted", err)
		}
	}
	baseline := signinLocalization(t)
	for index := range baseline.Catalogs[0].Messages {
		config := signinLocalization(t)
		config.Catalogs[0].Messages = append(config.Catalogs[0].Messages[:index], config.Catalogs[0].Messages[index+1:]...)
		if _, err := otphttp.NewSigninFeatureWithLocalization(c, config); !errors.Is(err, identityhttp.ErrInvalidInput) {
			t.Fatal("incomplete default catalog admitted", index, err)
		}
	}
	for _, oversized := range []bool{false, true} {
		config := signinLocalization(t)
		message := `<public> & "quoted"`
		if oversized {
			message = strings.Repeat("<", 8192)
		}
		for i := range config.Catalogs[0].Messages {
			config.Catalogs[0].Messages[i].Template = message
		}
		config.Catalogs[1].Messages = config.Catalogs[1].Messages[:1]
		feature := localizedSigninFeature(t, c, &config)
		r := request(body)
		r.Header.Set("Accept-Language", "fi")
		w := httptest.NewRecorder()
		feature.Operations()[0].Handler.ServeHTTP(w, r)
		var out map[string]any
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		if w.Code != 503 || out["error"] != "unavailable" || len(w.Body.Bytes()) > 16384 {
			t.Fatal("translation changed or exceeded original response", out)
		}
		if oversized {
			if out["message"] != nil || w.Header().Get("Content-Language") != "" {
				t.Fatal("oversized escaped response must stay machine-only")
			}
		} else if out["message"] != message || w.Header().Get("Content-Language") != "en" {
			t.Fatal("fallback language or JSON escaping is wrong", out)
		}
	}
}

func TestSigninLocalizationWireAndRouterKeepSelectedProjection(t *testing.T) {
	for _, selected := range []bool{false, true} {
		t.Run(strconv.FormatBool(selected), func(t *testing.T) {
			c, owner, body := fixture(t)
			var config *otphttp.SigninLocalizationConfig
			if selected {
				localization := signinLocalization(t)
				config = &localization
			}
			feature := localizedSigninFeature(t, c, config)
			ops, err := identityhttp.NewOperationDescriptors(identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
			if err != nil {
				t.Fatal(err)
			}
			h, document, err := identityhttp.NewRouter(identityhttp.TransportPolicy{Network: c.Network, HandlerTimeout: c.MaximumDuration, Document: identityhttp.DocumentConfig{Title: "Identity", Version: "1"}}, ops, []identityhttp.MiddlewareDescriptor{hook(identityhttp.MiddlewareAfterHandler, func(w http.ResponseWriter, r *http.Request, next http.Handler) { next.ServeHTTP(w, r) })})
			if err != nil {
				t.Fatal(err)
			}
			parsed, err := openapi.ParseJSON(context.Background(), bytes.NewReader(document.JSON()), parse.DefaultLimits())
			if err != nil {
				t.Fatal(err)
			}
			for _, mode := range []string{"failure", "success", "router-origin"} {
				if mode == "success" {
					owner.result = func(_ context.Context, request otp.SigninRequest) (otp.SigninResult, error) {
						return issuance(t, c, request), nil
					}
				}
				r := request(body)
				r.Header.Set("Accept-Language", "fi")
				if mode == "router-origin" {
					r.Header.Set("Origin", "https://foreign.example")
				}
				w := httptest.NewRecorder()
				h.ServeHTTP(w, r)
				media := "application/json"
				response := w.Body.Bytes()
				if mode == "router-origin" {
					media = "text/plain"
					if string(response) != "identity.http.origin_denied\n" || w.Header().Get("Content-Language") != "" {
						t.Fatal("shared router denial was localized")
					}
					response, _ = json.Marshal(string(response))
				}
				node := parsed.Raw()
				for _, key := range []string{"paths", "/v1/otp/signin", "post", "responses", strconv.Itoa(w.Code), "content", media, "schema"} {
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
					t.Fatal("actual response violates selected schema", mode, err, report.Diagnostics())
				}
				if media == "application/json" {
					var out map[string]any
					if err := json.Unmarshal(response, &out); err != nil {
						t.Fatal(err)
					}
					if (out["message"] != nil) != (selected && mode == "failure") {
						t.Fatal("router rebinding changed selected localization", out)
					}
					out["message"] = "public text"
					candidate, _ := json.Marshal(out)
					instance, _ = parse.JSON(context.Background(), bytes.NewReader(candidate), parse.DefaultLimits())
					report, err = validate.SchemaInstance(context.Background(), parsed, node, instance, validate.InstanceOptions{})
					if err != nil || report.Valid() != (selected && mode == "failure") {
						t.Fatal("message must be confined to selected errors", mode, err)
					}
				}
			}
		})
	}
}

func TestSigninLocalizationEmailCompositionLeavesSendAndRecoveryUnchanged(t *testing.T) {
	c, owner, body := fixture(t)
	send, sender, _ := sendFixture(t)
	recovery, history, _, _ := recoveryFixture(t)
	config := signinLocalization(t)
	feature, err := otphttp.NewEmailSigninFeatureWithLocalization(send, c, recovery, config)
	if err != nil {
		t.Fatal(err)
	}
	_, document, err := identityhttp.NewDocumentedHandler(context.Background(), identityhttp.DocumentConfig{Title: "Identity", Version: "1"}, identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
	if err != nil {
		t.Fatal("localized aggregation lost original scheme custody", err)
	}
	if _, err := openapi.ParseJSON(context.Background(), bytes.NewReader(document.JSON()), parse.DefaultLimits()); err != nil {
		t.Fatal(err)
	}
	operations := feature.Operations()
	if len(operations) != 3 || sender.calls != 0 || owner.attempts != 0 || history.calls != 0 {
		t.Fatal("construction changed selection or invoked owners")
	}
	for _, operation := range operations {
		r := request(body)
		r.URL.Path = operation.Route.Path
		r.URL.RawQuery = "unexpected=value"
		r.Header.Set("Accept-Language", "fi")
		w := httptest.NewRecorder()
		operation.Handler.ServeHTTP(w, r)
		var out map[string]any
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		localized := r.URL.Path == "/v1/otp/signin"
		if w.Code != 400 || out["error"] != "invalid_request" || (out["message"] != nil) != localized || (w.Header().Get("Content-Language") != "") != localized || w.Header().Get("Set-Cookie") != "" || w.Header().Get("X-CSRF-Token") != "" {
			t.Fatal("selection changed sibling operation", r.URL.Path, w.Code, out)
		}
	}
}
