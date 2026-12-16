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

	"github.com/faustbrian/go-identifier/v2"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	passwordhttp "github.com/faustbrian/go-identity/http/password"
	"github.com/faustbrian/go-identity/i18n"
	"github.com/faustbrian/go-identity/password"
	openapi "github.com/faustbrian/go-openapi/v2"
	"github.com/faustbrian/go-openapi/v2/parse"
	"github.com/faustbrian/go-openapi/v2/validate"
	ratelimit "github.com/faustbrian/go-rate-limit/v2"
)

func resetRequestLocalization(t *testing.T) passwordhttp.ResetRequestLocalizationConfig {
	t.Helper()
	config := passwordhttp.ResetRequestLocalizationConfig{DefaultLocale: "en"}
	for _, locale := range []string{"en", "fi"} {
		var messages []i18n.Message
		for _, code := range []string{"invalid_request", "origin_denied", "https_required", "not_found", "method_not_allowed", "misdirected_request", "rate_limited", "rate_limiter_unavailable", "denied", "unavailable", "conflict", "in_progress"} {
			messages = append(messages, i18n.Message{ID: i18n.MessageID("identity.password.reset-request." + code), Template: locale + ": " + code})
		}
		catalog, err := i18n.NewCatalog(locale, messages)
		if err != nil {
			t.Fatal(err)
		}
		config.Catalogs = append(config.Catalogs, catalog)
	}
	return config
}

// Only the native workflow IO port is doubled; decoding, origin, signed device,
// shared rate admission and the selected HTTP handler remain real.
type localizedResetRequestWork struct {
	*resetRequestWork
	outcome   identity.CommitOutcome
	err       error
	sourceErr error
}

// Reset admission uses AdmitStrict, not atomicOwner's AdmitAtomicStrict flag.
// Supply a complete typed backend denial so the real rate owner projects it.
type resetRequestDeniedStrictRate struct{ *atomicOwner }

func (s *resetRequestDeniedStrictRate) AdmitStrict(_ context.Context, r ratelimit.Request) (ratelimit.Decision, error) {
	s.calls++
	return ratelimit.Decision{Allowed: false, Limit: r.Policy.Limit(), Remaining: 0, Reset: r.Now.Add(r.Policy.Period()), RetryAfter: time.Second, Reason: ratelimit.ReasonLimited}, ratelimit.ErrRejected
}

func (s *localizedResetRequestWork) ResetRequestRateSource(_ context.Context, input identifier.Input) (string, error) {
	s.reads++
	if s.base.rate.calls != 1 {
		panic("reset normalization preceded IP admission")
	}
	return strings.ToLower(string(input)), s.sourceErr
}

func (s *localizedResetRequestWork) ResetRequest(ctx context.Context, r password.ResetRequestRequest) (password.ResetRequestResult, error) {
	result, err := s.resetRequestWork.ResetRequest(ctx, r)
	if err != nil {
		return result, err
	}
	if s.outcome != identity.CommitOutcomeInvalid {
		result.Outcome = s.outcome
		result.Accepted = s.outcome == identity.CommitOutcomeCommitted
	}
	return result, s.err
}

func newLocalizedResetRequest(t *testing.T) (*changeFixture, passwordhttp.ResetRequestConfig, *localizedResetRequestWork, *http.Request) {
	t.Helper()
	f, signup, _, device := newSignup(t)
	work := &localizedResetRequestWork{resetRequestWork: &resetRequestWork{base: f}}
	c := passwordhttp.ResetRequestConfig{Network: signup.Network, Service: work, Rate: signup.Rate, Origin: signup.Origin, CallbackURL: "https://identity.test/reset", Device: signup.Device, ActorID: signup.ActorID, PolicyRevision: signup.PolicyRevision, Now: signup.Now, MaximumDuration: signup.MaximumDuration}
	r := signupRequest(f, device)
	r.URL.Path, r.RequestURI = "/v1/password/reset-request", "/v1/password/reset-request"
	r.Body = signupBody(r, resetRequestCaptchaBody(""))
	return f, c, work, r
}

func resetRequestPublicBody(t *testing.T, w *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var body map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Set-Cookie") != "" || w.Header().Get("X-CSRF-Token") != "" {
		t.Fatal("reset localization changed credential or cache custody", w.Header())
	}
	for _, private := range []string{"private-native-diagnostic", "person@", "missing@", "synthetic-reset-captcha", "captchaToken", "idempotencyKey", "password", "sessionToken", "recipient"} {
		if strings.Contains(w.Body.String(), private) {
			t.Fatal("reset response disclosed protected input or private diagnostics")
		}
	}
	return body
}

func TestResetRequestLocalizationNegotiatesAndFreezesCatalogs(t *testing.T) {
	for _, tc := range []struct {
		name      string
		languages []string
		locale    string
	}{
		{"weighted-region", []string{"en;q=0.4, fi-FI;q=0.8"}, "fi"},
		{"omitted-ignores-cookie", nil, "en"},
		{"unsupported-default", []string{"de"}, "en"},
		{"malformed-default", []string{"fi;q=broken"}, "en"},
		{"repeated-fields-default", []string{"fi", "en"}, "en"},
		{"oversized-default", []string{strings.Repeat("x", 4097)}, "en"},
		{"explicitly-excludes-all", []string{"*;q=0"}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, c, work, r := newLocalizedResetRequest(t)
			work.outcome = identity.CommitOutcomeNotCommitted
			config := resetRequestLocalization(t)
			c.Localization = &config
			handler, err := passwordhttp.NewResetRequestHandler(c)
			if err != nil {
				t.Fatal(err)
			}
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
			body := resetRequestPublicBody(t, w)
			if w.Code != http.StatusForbidden || body["error"] != "denied" || body["accepted"] != false || body["commitOutcome"] != "not_committed" || w.Header().Get("Content-Language") != tc.locale || !slices.Contains(w.Header().Values("Vary"), "Accept-Language") {
				t.Fatal("public localization changed native denial", w.Code, body, w.Header())
			}
			if tc.locale == "" && body["message"] != nil || tc.locale != "" && body["message"] != tc.locale+": denied" {
				t.Fatal("wrong public translation or machine-only fallback", body)
			}
			if work.calls != 1 || work.reads != 1 || work.last.DeliveryLocales != nil {
				t.Fatal("public localization changed native dispatch or selected email locales")
			}
		})
	}
}

func TestResetRequestLocalizationPreservesNativeEnvelope(t *testing.T) {
	for _, tc := range []struct {
		name, code, outcome, retry string
		status                     int
		entered                    bool
	}{
		{"invalid-request", "invalid_request", "none", "", 400, false},
		{"origin", "origin_denied", "none", "", 403, false},
		{"path", "not_found", "none", "", 404, false},
		{"method", "method_not_allowed", "none", "", 405, false},
		{"rate-limited", "rate_limited", "none", "1", 429, false},
		{"rate-outage", "rate_limiter_unavailable", "none", "", 503, false},
		{"source-outage", "unavailable", "none", "", 503, false},
		{"native-diagnostic", "unavailable", "committed", "", 503, true},
		{"denied", "denied", "not_committed", "", 403, true},
		{"unknown", "unavailable", "unknown", "", 503, true},
		{"conflict", "conflict", "conflict", "", 409, true},
		{"in-progress", "in_progress", "in_progress", "1", 409, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var original map[string]any
			for _, selected := range []bool{false, true} {
				f, c, work, r := newLocalizedResetRequest(t)
				r.Header.Set("Accept-Language", "fi")
				switch tc.name {
				case "invalid-request":
					r.URL.RawQuery = "unexpected=value"
				case "origin":
					r.Header.Set("Origin", "https://foreign.test")
				case "path":
					r.URL.Path = "/foreign"
				case "method":
					r.Method = http.MethodGet
				case "rate-limited":
					limited, err := identityhttp.NewAuthRateLimiter(identityhttp.AuthRateConfig{Shared: &resetRequestDeniedStrictRate{f.rate}, Namespace: "reset-localization-denied", IdentifierKey: [32]byte{1}, Now: c.Now, MaximumDuration: time.Second})
					if err != nil {
						t.Fatal(err)
					}
					t.Cleanup(func() { limited.Close() })
					c.Rate = limited
				case "rate-outage":
					f.rate.fail = true
				case "source-outage":
					work.sourceErr = errors.New("private-native-diagnostic")
				case "native-diagnostic":
					work.err = errors.New("private-native-diagnostic")
				case "denied":
					work.outcome = identity.CommitOutcomeNotCommitted
				case "unknown":
					work.outcome = identity.CommitOutcomeUnknown
				case "conflict":
					work.outcome = identity.CommitOutcomeConflict
				case "in-progress":
					work.outcome = identity.CommitOutcomeInProgress
				}
				if selected {
					config := resetRequestLocalization(t)
					c.Localization = &config
				}
				handler, err := passwordhttp.NewResetRequestHandler(c)
				if err != nil {
					t.Fatal(err)
				}
				w := signupRecorder(handler, r)
				body := resetRequestPublicBody(t, w)
				if w.Code != tc.status || body["error"] != tc.code || body["accepted"] != false || body["commitOutcome"] != tc.outcome || w.Header().Get("Retry-After") != tc.retry {
					t.Fatal("localization changed native classification", w.Code, body, w.Header())
				}
				if tc.name == "method" && w.Header().Get("Allow") != http.MethodPost {
					t.Fatal("localized method denial lost Allow")
				}
				if tc.entered {
					wantRecovery := map[string]any{"attemptID": "AQEBAQEBAQEBAQEBAQEBAQ", "tenantID": "tenant-a", "actorID": string(c.ActorID), "actorKind": "service-account"}
					if work.calls != 1 || work.reads != 1 || f.rate.calls != 2 || body["commandID"] != "AgICAgICAgICAgICAgICAg" || !reflect.DeepEqual(body["recovery"], wantRecovery) {
						t.Fatal("localized error lost original attempt and receipt identity", body)
					}
				} else if work.calls != 0 || body["commandID"] != nil || body["recovery"] != nil {
					t.Fatal("pre-handler failure invented a native attempt", body)
				}
				if selected {
					if body["message"] != "fi: "+tc.code || w.Header().Get("Content-Language") != "fi" || !slices.Contains(w.Header().Values("Vary"), "Accept-Language") {
						t.Fatal("selected error omitted public translation", body, w.Header())
					}
					delete(body, "message")
					if !reflect.DeepEqual(body, original) {
						t.Fatal("localized projection replaced machine or command identity", original, body)
					}
				} else {
					if body["message"] != nil || w.Header().Get("Content-Language") != "" || slices.Contains(w.Header().Values("Vary"), "Accept-Language") {
						t.Fatal("omitted localization changed legacy errors")
					}
					original = body
				}
			}
		})
	}
}

func TestResetRequestLocalizationKeepsAcceptedEnumerationNeutral(t *testing.T) {
	var original []byte
	for _, input := range []string{"person@EXAMPLE.test", "missing@EXAMPLE.test"} {
		for _, selected := range []bool{false, true} {
			_, c, work, r := newLocalizedResetRequest(t)
			if selected {
				config := resetRequestLocalization(t)
				c.Localization = &config
			}
			r.Header.Set("Accept-Language", "fi")
			r.Body = signupBody(r, strings.Replace(resetRequestCaptchaBody(""), "person@EXAMPLE.test", input, 1))
			handler, err := passwordhttp.NewResetRequestHandler(c)
			if err != nil {
				t.Fatal(err)
			}
			w := signupRecorder(handler, r)
			body := resetRequestPublicBody(t, w)
			if w.Code != 200 || body["accepted"] != true || body["commitOutcome"] != "committed" || body["message"] != nil || body["error"] != nil || w.Header().Get("Content-Language") != "" || slices.Contains(w.Header().Values("Vary"), "Accept-Language") || work.calls != 1 || work.last.Identifier != identifier.Input(input) {
				t.Fatal("selected localization changed neutral native acceptance", w.Code, body)
			}
			if original != nil && !bytes.Equal(original, w.Body.Bytes()) {
				t.Fatal("recipient input or opt-in changed Accepted payload bytes")
			}
			original = bytes.Clone(w.Body.Bytes())
		}
	}
}

func TestResetRequestLocalizationPreservesCaptchaAndCSRFAdmission(t *testing.T) {
	for _, mode := range []string{"accepted", "native-outage", "missing-origin", "missing-device", "missing-key"} {
		t.Run(mode, func(t *testing.T) {
			f, c, work, r := newResetRequestCaptcha(t)
			config := resetRequestLocalization(t)
			c.Localization = &config
			r.Header.Set("Accept-Language", "fi")
			r.Body = signupBody(r, resetRequestCaptchaBody(`,"captchaToken":"synthetic-reset-captcha"`))
			want, code := 200, ""
			switch mode {
			case "native-outage":
				work.err = errors.New("private-native-diagnostic")
				want, code = 503, "unavailable"
			case "missing-origin":
				r.Header.Del("Origin")
				want, code = 403, "origin_denied"
			case "missing-device":
				r.Header.Del("Cookie")
				want, code = 400, "invalid_request"
			case "missing-key":
				r.Header.Del("Idempotency-Key")
				want, code = 400, "invalid_request"
			}
			handler, _ := resetRequestCaptchaDocument(t, c, true)
			w := signupRecorder(handler, r)
			if w.Code != want || work.ordinaryCalls != 0 || w.Header().Get("Set-Cookie") != "" || w.Header().Get("X-CSRF-Token") != "" {
				t.Fatal("localization bypassed CAPTCHA or browser admission", w.Code)
			}
			body := resetRequestPublicBody(t, w)
			if code != "" && (body["error"] != code || body["message"] != "fi: "+code) || code == "" && (body["accepted"] != true || body["message"] != nil) {
				t.Fatal("selected CAPTCHA error projection changed", body)
			}
			if mode == "accepted" || mode == "native-outage" {
				if work.captchaCalls != 1 || work.reads != 1 || f.rate.calls != 2 || work.token != "synthetic-reset-captcha" || !bytes.Equal(work.borrowed, make([]byte, len(work.borrowed))) {
					t.Fatal("localization changed selected CAPTCHA dispatch or byte cleanup")
				}
			} else if work.captchaCalls != 0 || work.reads != 0 || f.rate.calls != 0 {
				t.Fatal("failed browser admission reached native or rate work")
			}
		})
	}
}

func TestResetRequestLocalizationKeepsSharedRouterCSRFDenialPlaintext(t *testing.T) {
	f, c, work, r := newResetRequestCaptcha(t)
	config := resetRequestLocalization(t)
	c.Localization = &config
	feature, err := passwordhttp.NewFeatureWithResetRequestCaptcha(passwordhttp.FeatureConfig{ResetRequest: &c})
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
	r.Body = signupBody(r, resetRequestCaptchaBody(`,"captchaToken":"synthetic-reset-captcha"`))
	w := signupRecorder(handler, r)
	if w.Code != http.StatusForbidden || w.Body.String() != "identity.http.origin_denied\n" || w.Header().Get("Content-Language") != "" || slices.Contains(w.Header().Values("Vary"), "Accept-Language") || w.Header().Get("Set-Cookie") != "" || w.Header().Get("X-CSRF-Token") != "" || work.captchaCalls != 0 || work.ordinaryCalls != 0 || work.reads != 0 || f.rate.calls != 0 {
		t.Fatal("localization changed shared-router CSRF denial or entered native work", w.Code, w.Body.String())
	}
}

func TestResetRequestLocalizationAdvertisesOnlySelectedPublicErrorMetadata(t *testing.T) {
	for _, delivery := range []bool{false, true} {
		for _, selected := range []bool{false, true} {
			_, c, work, r := newLocalizedResetRequest(t)
			if delivery {
				c.DeliveryLocales = &passwordhttp.ResetDeliveryLocaleConfig{SupportedLocales: []string{"en", "fi"}, DefaultLocale: "en"}
			}
			if selected {
				config := resetRequestLocalization(t)
				c.Localization = &config
			}
			work.outcome = identity.CommitOutcomeNotCommitted
			r.Header.Set("Accept-Language", "fi")
			feature, err := passwordhttp.NewFeature(passwordhttp.FeatureConfig{ResetRequest: &c})
			if err != nil {
				t.Fatal(err)
			}
			handler, doc, err := identityhttp.NewDocumentedHandler(t.Context(), identityhttp.DocumentConfig{Title: "Reset", Version: "1"}, identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
			if err != nil {
				t.Fatal(err)
			}
			var wire struct {
				Paths map[string]map[string]struct {
					Parameters []struct{ Name string }
					Responses  map[string]struct{ Headers map[string]json.RawMessage }
				}
			}
			if err := json.Unmarshal(doc.JSON(), &wire); err != nil {
				t.Fatal(err)
			}
			op := wire.Paths["/v1/password/reset-request"]["post"]
			languages := 0
			for _, parameter := range op.Parameters {
				if parameter.Name == "Accept-Language" {
					languages++
				}
			}
			wantLanguages := 0
			if delivery || selected {
				wantLanguages = 1
			}
			if languages != wantLanguages {
				t.Fatal("public and delivery locale options duplicated or omitted the language header")
			}
			for _, status := range []string{"400", "403", "404", "405", "409", "421", "429", "503"} {
				_, hasLanguage := op.Responses[status].Headers["Content-Language"]
				_, hasVary := op.Responses[status].Headers["Vary"]
				if hasLanguage != selected || hasVary != selected {
					t.Fatal("template-only or unselected operation advertised public localization")
				}
			}
			w := signupRecorder(handler, r)
			body := resetRequestPublicBody(t, w)
			if w.Code != http.StatusForbidden || body["error"] != "denied" || selected && body["message"] != "fi: denied" || !selected && body["message"] != nil {
				t.Fatal("documented selected error disagrees with public response", w.Code, body)
			}
			parsed, err := openapi.ParseJSON(t.Context(), bytes.NewReader(doc.JSON()), parse.DefaultLimits())
			if err != nil {
				t.Fatal(err)
			}
			node := parsed.Raw()
			for _, key := range []string{"paths", "/v1/password/reset-request", "post", "responses", "403", "content", "application/json", "schema"} {
				var ok bool
				node, ok = node.Lookup(key)
				if !ok {
					t.Fatal("selected error schema missing", key)
				}
			}
			instance, err := parse.JSON(t.Context(), bytes.NewReader(w.Body.Bytes()), parse.DefaultLimits())
			if err != nil {
				t.Fatal(err)
			}
			report, err := validate.SchemaInstance(t.Context(), parsed, node, instance, validate.InstanceOptions{Direction: validate.DirectionResponse})
			if err != nil || !report.Valid() {
				t.Fatal("actual public error contradicts the selected OpenAPI schema", err)
			}
		}
	}
}
