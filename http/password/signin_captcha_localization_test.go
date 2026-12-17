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
	"github.com/faustbrian/go-identity/session"
	openapi "github.com/faustbrian/go-openapi/v2"
	"github.com/faustbrian/go-openapi/v2/parse"
	"github.com/faustbrian/go-openapi/v2/validate"
)

func signinCaptchaLocalizedDocument(t *testing.T, c passwordhttp.SigninConfig, config passwordhttp.SigninLocalizationConfig) (http.Handler, []byte) {
	t.Helper()
	feature, err := passwordhttp.NewFeatureWithSigninCaptchaAndLocalization(passwordhttp.FeatureConfig{Signin: &c}, config)
	if err != nil {
		t.Fatal(err)
	}
	h, doc, err := identityhttp.NewDocumentedHandler(context.Background(), identityhttp.DocumentConfig{Title: "Localized CAPTCHA signin", Version: "1"}, identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
	if err != nil || len(doc.Operations()) != 1 {
		t.Fatal("combined signin composition", err)
	}
	return h, doc.JSON()
}

func TestSigninCaptchaLocalizationPreservesNativeOutcomeAndCustody(t *testing.T) {
	for _, scenario := range []struct {
		name, language, locale, code string
		status                       int
	}{
		{"denied-finnish", "fi-FI,en;q=0.5", "fi", "denied", 403},
		{"denied-fallback", "de", "en", "denied", 403},
		{"denied-malformed", "fi;q=broken", "en", "denied", 403},
		{"denied-excluded", "*;q=0", "", "denied", 403},
		{"native-error", "fi", "fi", "unavailable", 503},
		{"unknown", "fi", "fi", "unavailable", 503},
		{"conflict", "fi", "fi", "conflict", 409},
		{"in-progress", "fi", "fi", "in_progress", 409},
		{"success", "fi", "", "", 200},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			var original map[string]any
			var originalRetry string
			for _, localized := range []bool{false, true} {
				f, c, work, request := newSigninCaptcha(t)
				switch scenario.name {
				case "native-error":
					work.err = errors.New("private provider diagnostic")
				case "unknown":
					work.result.Issuance.CommitOutcome = identity.CommitOutcomeUnknown
				case "conflict":
					work.result.Issuance.CommitOutcome = identity.CommitOutcomeConflict
				case "in-progress":
					work.result.Issuance.CommitOutcome = identity.CommitOutcomeInProgress
					work.result.Issuance.RetryAfter = 1500 * time.Millisecond
				case "success":
					signinIssuance(t, f, c, work.signinWork)
				}
				var handler http.Handler
				if localized {
					config := signinLocalization(t)
					handler, _ = signinCaptchaLocalizedDocument(t, c, config)
					for i := range config.Catalogs {
						for j := range config.Catalogs[i].Messages {
							config.Catalogs[i].Messages[j].Template = "mutated catalog"
						}
					}
				} else {
					handler, _ = signinCaptchaDocument(t, c, true)
				}
				if work.reads != 0 || work.calls != 0 || f.rate.calls != 0 {
					t.Fatal("construction performed native IO")
				}
				const token = " synthetic-provider-token \t"
				encoded, _ := json.Marshal(token)
				request.Body = signupBody(request, signinCaptchaBody(`,"captchaToken":`+string(encoded)))
				request.Header.Set("Accept-Language", scenario.language)
				out := httptest.NewRecorder()
				handler.ServeHTTP(out, request)
				var body map[string]any
				if err := json.Unmarshal(out.Body.Bytes(), &body); err != nil {
					t.Fatal(err)
				}
				if out.Code != scenario.status || work.captchaCalls != 1 || work.ordinaryCalls != 0 || work.calls != 1 || work.reads != 1 || f.rate.calls != 2 {
					t.Fatalf("combined profile changed native dispatch or outcome: %d %v", out.Code, body)
				}
				if work.token != token || work.rawPassword != " synthetic-password " || work.last.Identifier != "person@EXAMPLE.test" || work.last.TenantID != "tenant-a" || work.last.Cookie.Token() != f.wire || work.last.PreAuthID != "AQEBAQEBAQEBAQEBAQEBAQ" || work.last.Origin != string(c.Origin) || work.last.Device == "" {
					t.Fatal("combined profile changed original native input")
				}
				if work.last.Password.Len() != 0 || !bytes.Equal(work.borrowed, make([]byte, len(token))) || strings.Contains(out.Body.String(), "private") || strings.Contains(out.Body.String(), "synthetic-") {
					t.Fatal("combined profile retained or disclosed sensitive input")
				}
				if scenario.name == "success" {
					cookies := out.Result().Cookies()
					if len(cookies) != 1 || cookies[0].Name != "__Host-identity_session" || !cookies[0].HttpOnly || !cookies[0].Secure || out.Header().Get("X-CSRF-Token") == "" || body["signedIn"] != true || body["commitOutcome"] != "committed" {
						t.Fatal("combined profile changed fresh credential delivery")
					}
					if _, err := session.ParseToken(cookies[0].Value); err != nil {
						t.Fatal(err)
					}
				} else if out.Header().Get("Set-Cookie") != "" || out.Header().Get("X-CSRF-Token") != "" || body["error"] != scenario.code {
					t.Fatal("combined failure changed machine code or delivered credentials")
				}
				_, hasMessage := body["message"]
				wantLocale := ""
				if localized {
					wantLocale = scenario.locale
				}
				if out.Header().Get("Content-Language") != wantLocale || hasMessage != (wantLocale != "") || wantLocale != "" && body["message"] != wantLocale+": "+scenario.code {
					t.Fatal("combined profile did not localize only the final public error", body)
				}
				if localized {
					delete(body, "message")
					if !reflect.DeepEqual(original, body) || out.Header().Get("Retry-After") != originalRetry {
						t.Fatal("localization changed original machine metadata or retry")
					}
				} else {
					original, originalRetry = body, out.Header().Get("Retry-After")
				}
			}
		})
	}
}

func TestSigninCaptchaLocalizationRequiresBothValidSelections(t *testing.T) {
	_, ordinary, _, _ := newSignin(t)
	_, c, _, _ := newSigninCaptcha(t)
	var absent *signinCaptchaWork
	typedNil := c
	typedNil.Service = absent
	for _, config := range []passwordhttp.FeatureConfig{{}, {Signin: &ordinary}, {Signin: &typedNil}} {
		feature, err := passwordhttp.NewFeatureWithSigninCaptchaAndLocalization(config, signinLocalization(t))
		if !errors.Is(err, identityhttp.ErrInvalidInput) || feature.ID() != "" {
			t.Fatal("combined profile accepted missing native CAPTCHA owner")
		}
	}
	feature, err := passwordhttp.NewFeatureWithSigninCaptchaAndLocalization(passwordhttp.FeatureConfig{Signin: &c}, passwordhttp.SigninLocalizationConfig{})
	if !errors.Is(err, identityhttp.ErrInvalidInput) || feature.ID() != "" {
		t.Fatal("combined profile accepted invalid localization")
	}
}

func TestSigninCaptchaLocalizationWireMatchesHandler(t *testing.T) {
	_, c, work, request := newSigninCaptcha(t)
	h, document := signinCaptchaLocalizedDocument(t, c, signinLocalization(t))
	var wire struct {
		Paths map[string]map[string]struct {
			Parameters  []struct{ Name string }
			RequestBody struct {
				Content map[string]struct {
					Schema struct {
						Required   []string
						Properties map[string]struct {
							Type                 string
							WriteOnly            bool
							MinLength, MaxLength int
						}
					}
				}
			}
			Responses map[string]struct{ Headers map[string]json.RawMessage }
		}
	}
	if err := json.Unmarshal(document, &wire); err != nil {
		t.Fatal(err)
	}
	op := wire.Paths["/v1/password/signin"]["post"]
	schema := op.RequestBody.Content["application/json"].Schema
	field := schema.Properties["captchaToken"]
	hasLanguage := false
	for _, p := range op.Parameters {
		hasLanguage = hasLanguage || p.Name == "Accept-Language"
	}
	if !slices.Contains(schema.Required, "captchaToken") || field.Type != "string" || !field.WriteOnly || field.MinLength != 1 || field.MaxLength != 8192 || !hasLanguage || op.Responses["403"].Headers["Content-Language"] == nil || op.Responses["200"].Headers["Content-Language"] != nil {
		t.Fatal("combined wire omitted selected CAPTCHA or error-localization contract")
	}
	request.Header.Set("Accept-Language", "fi")
	request.Body = signupBody(request, signinCaptchaBody(`,"captchaToken":"synthetic-token"`))
	out := httptest.NewRecorder()
	h.ServeHTTP(out, request)
	if out.Code != http.StatusForbidden || work.captchaCalls != 1 || work.ordinaryCalls != 0 {
		t.Fatal("combined wire handler changed native dispatch")
	}
	parsed, err := openapi.ParseJSON(context.Background(), bytes.NewReader(document), parse.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	node := parsed.Raw()
	for _, key := range []string{"paths", "/v1/password/signin", "post", "responses", "403", "content", "application/json", "schema"} {
		var ok bool
		node, ok = node.Lookup(key)
		if !ok {
			t.Fatal("missing selected error schema", key)
		}
	}
	instance, err := parse.JSON(context.Background(), bytes.NewReader(out.Body.Bytes()), parse.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	result, err := validate.SchemaInstance(context.Background(), parsed, node, instance, validate.InstanceOptions{Direction: validate.DirectionResponse})
	if err != nil || !result.Valid() {
		t.Fatal("actual combined response violates OpenAPI", err)
	}
}
