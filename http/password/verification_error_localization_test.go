package passwordhttp_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	passwordhttp "github.com/faustbrian/go-identity/http/password"
	"github.com/faustbrian/go-identity/i18n"
	"github.com/faustbrian/go-identity/password"
)

// Reuse the native-port transport fixtures: these tests prove additive public
// rendering, not native password validation, persistence or proof issuance.
func verificationErrorLocalization(t *testing.T) passwordhttp.VerificationLocalizationConfig {
	t.Helper()
	config := passwordhttp.VerificationLocalizationConfig{DefaultLocale: "en"}
	for _, locale := range []string{"en", "fi"} {
		var messages []i18n.Message
		for _, code := range []string{"invalid_request", "not_found", "method_not_allowed", "misdirected_request", "denied", "rate_limited", "unavailable"} {
			messages = append(messages, i18n.Message{ID: i18n.MessageID("identity.password.verify." + code), Template: locale + ": " + code})
		}
		catalog, err := i18n.NewCatalog(locale, messages)
		if err != nil {
			t.Fatal(err)
		}
		config.Catalogs = append(config.Catalogs, catalog)
	}
	return config
}

func verificationErrorFields(t *testing.T, w *httptest.ResponseRecorder, fixture *changeFixture, work *verificationWork) map[string]any {
	t.Helper()
	var body map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body["verified"] != false || body["proof"] != nil || work.last.Password.Len() != 0 {
		t.Fatal("error delivered proof or retained password custody")
	}
	if w.Header().Get("Set-Cookie") != "" || w.Header().Get("X-CSRF-Token") != "" || w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("X-Content-Type-Options") != "nosniff" || w.Header().Get("Content-Type") != "application/json" {
		t.Fatal("localization changed response credential or cache boundaries")
	}
	for _, private := range []string{fixture.wire, "synthetic-current-password", "session-a", "user-a", "private native diagnostic", "signature", "credential"} {
		if strings.Contains(strings.ToLower(w.Body.String()), strings.ToLower(private)) {
			t.Fatal("public verification error disclosed private data")
		}
	}
	return body
}

func TestBearerVerificationErrorLocalizationPreservesMachineAndAdmissionSemantics(t *testing.T) {
	for _, scenario := range []struct {
		name                 string
		status               int
		code, outcome, retry string
		reads, rates, calls  int
	}{
		{"invalid-request", 400, "invalid_request", "none", "", 0, 0, 0},
		{"path", 404, "not_found", "none", "", 0, 0, 0},
		{"method", 405, "method_not_allowed", "none", "", 0, 0, 0},
		{"host", 421, "misdirected_request", "none", "", 0, 0, 0},
		{"session-denied", 401, "denied", "none", "", 1, 0, 0},
		{"rate-limited", 429, "rate_limited", "none", "1", 1, 1, 0},
		{"rate-outage", 503, "unavailable", "none", "", 1, 1, 0},
		{"native-denied", 403, "denied", "committed", "", 1, 1, 1},
		{"native-error", 503, "unavailable", "committed", "", 1, 1, 1},
		{"not-committed", 503, "unavailable", "not_committed", "", 1, 1, 1},
		{"unknown", 503, "unavailable", "unknown", "", 1, 1, 1},
		{"conflict", 503, "unavailable", "conflict", "", 1, 1, 1},
		{"in-progress", 503, "unavailable", "in_progress", "", 1, 1, 1},
		{"mismatch", 403, "denied", "none", "", 1, 1, 1},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			var original []byte
			for _, selected := range []bool{false, true} {
				f, config, work := newVerification(t)
				r := verificationRequest(f)
				r.Header.Set("Accept-Language", "fi")
				switch scenario.name {
				case "invalid-request":
					r.URL.RawQuery = "unexpected=value"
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
				case "rate-outage":
					f.rate.fail = true
				case "native-denied":
					work.err = identity.ForbiddenError{}
				case "mismatch":
					work.result = password.VerificationResult{}
				default:
					work.err = errors.New("private native diagnostic")
					switch scenario.name {
					case "not-committed":
						work.result.Outcome = identity.CommitOutcomeNotCommitted
					case "unknown":
						work.result.Outcome = identity.CommitOutcomeUnknown
					case "conflict":
						work.result.Outcome = identity.CommitOutcomeConflict
					case "in-progress":
						work.result.Outcome = identity.CommitOutcomeInProgress
					}
				}
				if selected {
					localization := verificationErrorLocalization(t)
					config.Localization = &localization
				}
				w := serveVerification(t, config, r)
				body := verificationErrorFields(t, w, f, work)
				if w.Code != scenario.status || body["error"] != scenario.code || body["commitOutcome"] != scenario.outcome || w.Header().Get("Retry-After") != scenario.retry {
					t.Fatal("localization changed original machine classification", w.Code, body)
				}
				if f.reader.calls != scenario.reads || f.rate.calls != scenario.rates || work.calls != scenario.calls {
					t.Fatal("localization changed original admission or native invocation")
				}
				if scenario.calls == 1 && scenario.name != "mismatch" {
					if body["commandID"] != string(work.result.CommandID) {
						t.Fatal("localization lost original command observation")
					}
				} else if body["commandID"] != nil {
					t.Fatal("localization invented a command observation")
				}
				if scenario.name == "method" && w.Header().Get("Allow") != http.MethodPost {
					t.Fatal("localized method denial lost Allow")
				}
				if selected {
					if body["message"] != "fi: "+scenario.code || w.Header().Get("Content-Language") != "fi" || !slices.Contains(w.Header().Values("Vary"), "Accept-Language") {
						t.Fatal("missing selected public translation")
					}
					delete(body, "message")
				} else if body["message"] != nil || w.Header().Get("Content-Language") != "" || slices.Contains(w.Header().Values("Vary"), "Accept-Language") {
					t.Fatal("default verification acquired localization")
				}
				encoded, err := json.Marshal(body)
				if err != nil {
					t.Fatal(err)
				}
				if selected && !bytes.Equal(original, encoded) {
					t.Fatal("localization changed the original closed error envelope")
				}
				original = encoded
			}
		})
	}
}

func TestBearerVerificationErrorLocalizationBoundsNegotiationAndFreezesCatalogs(t *testing.T) {
	for _, scenario := range []struct {
		name      string
		languages []string
		locale    string
	}{
		{"weighted-region", []string{"fi-FI,en;q=0.5"}, "fi"},
		{"default", nil, "en"},
		{"unsupported", []string{"de"}, "en"},
		{"malformed", []string{"fi;q=broken"}, "en"},
		{"repeated-fields", []string{"fi", "en"}, "en"},
		{"repeated-ranges", []string{"fi,FI;q=0.5"}, "en"},
		{"oversized", []string{strings.Repeat("x", 4097)}, "en"},
		{"excluded", []string{"*;q=0"}, ""},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			f, config, work := newVerification(t)
			work.err = errors.New("private native diagnostic")
			work.result.Outcome = identity.CommitOutcomeUnknown
			localization := verificationErrorLocalization(t)
			config.Localization = &localization
			handler, err := passwordhttp.NewBearerVerificationHandler(config)
			if err != nil {
				t.Fatal(err)
			}
			for i := range localization.Catalogs {
				for j := range localization.Catalogs[i].Messages {
					localization.Catalogs[i].Messages[j].Template = "changed after construction"
				}
			}
			localization.DefaultLocale = "fi"
			r := verificationRequest(f)
			for _, language := range scenario.languages {
				r.Header.Add("Accept-Language", language)
			}
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, r)
			body := verificationErrorFields(t, w, f, work)
			message, exists := body["message"]
			if w.Code != http.StatusServiceUnavailable || body["error"] != "unavailable" || body["commitOutcome"] != "unknown" || body["commandID"] != string(work.result.CommandID) || w.Header().Get("Content-Language") != scenario.locale || !slices.Contains(w.Header().Values("Vary"), "Accept-Language") {
				t.Fatal("locale negotiation changed original machine semantics")
			}
			if scenario.locale == "" && exists || scenario.locale != "" && message != scenario.locale+": unavailable" {
				t.Fatal("wrong frozen translation or machine-only fallback")
			}
		})
	}
}

func TestBearerVerificationErrorLocalizationPreservesStateAndSuccessProof(t *testing.T) {
	for _, nativeError := range []bool{false, true} {
		t.Run(map[bool]string{false: "success", true: "native-error"}[nativeError], func(t *testing.T) {
			var original []byte
			for _, selected := range []bool{false, true} {
				f, config, work := newVerification(t)
				if nativeError {
					work.err = errors.New("private native diagnostic")
				}
				if selected {
					localization := verificationErrorLocalization(t)
					config.Localization = &localization
				}
				var observed passwordhttp.VerificationResponse
				var attempted, stateSeen bool
				handler, err := passwordhttp.NewBearerVerificationHandlerWithMiddleware(config, []identityhttp.MiddlewareDescriptor{{Owner: "identity/password", Middleware: identityhttp.Middleware{Name: "observe-original", Phase: identityhttp.MiddlewareBeforeHandler, Order: 1, Handler: func(next http.Handler) http.Handler {
					return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
						state, ok := identityhttp.PipelineValue[passwordhttp.VerificationState](r)
						if !ok {
							t.Fatal("missing original verification state")
						}
						tenant, user, ok := state.Principal()
						if !ok || tenant != "tenant-a" || user != "user-a" {
							t.Fatal("localization changed original principal")
						}
						next.ServeHTTP(w, r)
						observed, attempted = state.Attempt()
						stateSeen = true
					})
				}}}})
				if err != nil {
					t.Fatal(err)
				}
				r := verificationRequest(f)
				r.Header.Set("Accept-Language", "fi")
				w := httptest.NewRecorder()
				handler.ServeHTTP(w, r)
				if !stateSeen || !attempted || work.calls != 1 || f.reader.calls != 1 || f.rate.calls != 1 || work.last.Password.Len() != 0 || work.last.Session.Token() != f.wire || work.last.Caller.Request.Action != "identity.password.verify" {
					t.Fatal("localization changed original custody, state or admission")
				}
				var response passwordhttp.VerificationResponse
				if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil {
					t.Fatal(err)
				}
				stateJSON, err := json.Marshal(observed)
				if err != nil {
					t.Fatal(err)
				}
				responseJSON, err := json.Marshal(response)
				if err != nil || !bytes.Equal(stateJSON, responseJSON) {
					t.Fatal("localized response changed original typed state")
				}
				if nativeError {
					body := verificationErrorFields(t, w, f, work)
					if w.Code != http.StatusServiceUnavailable || response.Error != "unavailable" || selected && body["message"] != "fi: unavailable" {
						t.Fatal("original native error changed")
					}
					continue
				}
				proof := work.result.Proof
				if w.Code != 200 || !response.Verified || response.Proof == nil || response.Proof.ProofID != string(proof.Proof.ID) || response.Proof.Purpose != string(proof.Proof.Purpose) || response.Proof.Action != proof.Action || response.Proof.Audience != proof.Proof.Audience || !response.Proof.IssuedAt.Equal(proof.Proof.IssuedAt) || !response.Proof.ExpiresAt.Equal(proof.Proof.ExpiresAt) || response.CommandID != work.result.CommandID || response.CommitOutcome != "committed" {
					t.Fatal("success lost original proof projection")
				}
				if w.Header().Get("Content-Language") != "" || slices.Contains(w.Header().Values("Vary"), "Accept-Language") || strings.Contains(w.Body.String(), `"message"`) {
					t.Fatal("success acquired error localization")
				}
				if w.Header().Get("Set-Cookie") != "" || w.Header().Get("X-CSRF-Token") != "" || w.Header().Get("Cache-Control") != "no-store" || strings.Contains(w.Body.String(), f.wire) || strings.Contains(w.Body.String(), "synthetic-current-password") {
					t.Fatal("success acquired credential or password leakage")
				}
				if selected && !bytes.Equal(original, w.Body.Bytes()) {
					t.Fatal("localization changed successful response bytes")
				}
				original = bytes.Clone(w.Body.Bytes())
			}
		})
	}
}

func TestBearerVerificationErrorLocalizationRenderingFallbackIsBounded(t *testing.T) {
	for _, mode := range []string{"fallback", "oversized", "canceled"} {
		t.Run(mode, func(t *testing.T) {
			f, config, work := newVerification(t)
			work.err = identity.ForbiddenError{}
			localization := verificationErrorLocalization(t)
			message := `<public> & "quoted"`
			if mode == "oversized" {
				message = strings.Repeat("<", 8192)
			}
			for i := range localization.Catalogs[0].Messages {
				localization.Catalogs[0].Messages[i].Template = message
			}
			localization.Catalogs[1].Messages = localization.Catalogs[1].Messages[:1]
			config.Localization = &localization
			r := verificationRequest(f)
			r.Header.Set("Accept-Language", "fi")
			if mode == "canceled" {
				ctx, cancel := context.WithCancel(r.Context())
				cancel()
				r = r.WithContext(ctx)
			}
			w := serveVerification(t, config, r)
			body := verificationErrorFields(t, w, f, work)
			if mode == "canceled" {
				if w.Code != http.StatusServiceUnavailable || body["error"] != "unavailable" || body["commitOutcome"] != "none" || body["message"] != nil || w.Header().Get("Content-Language") != "" || work.calls != 0 {
					t.Fatal("canceled operation localized or invoked native work")
				}
				return
			}
			if w.Code != http.StatusForbidden || body["error"] != "denied" || body["commitOutcome"] != "committed" || body["commandID"] != string(work.result.CommandID) {
				t.Fatal("rendering changed original native observation")
			}
			if mode == "oversized" {
				if body["message"] != nil || w.Header().Get("Content-Language") != "" || w.Body.Len() > 16384 {
					t.Fatal("oversized final JSON did not retain bounded machine-only error")
				}
			} else if body["message"] != message || w.Header().Get("Content-Language") != "en" || strings.Contains(w.Body.String(), "<public>") {
				t.Fatal("fallback language or JSON escaping changed")
			}
		})
	}
}

func TestBearerVerificationErrorLocalizationRequiresCompleteParameterFreeDefault(t *testing.T) {
	_, config, _ := newVerification(t)
	for _, missing := range verificationErrorLocalization(t).Catalogs[0].Messages {
		t.Run(string(missing.ID), func(t *testing.T) {
			localization := verificationErrorLocalization(t)
			localization.Catalogs[0].Messages = slices.DeleteFunc(localization.Catalogs[0].Messages, func(message i18n.Message) bool { return message.ID == missing.ID })
			config.Localization = &localization
			if handler, err := passwordhttp.NewBearerVerificationHandler(config); handler != nil || !errors.Is(err, identityhttp.ErrInvalidInput) {
				t.Fatal("incomplete default public messages accepted")
			}
		})
	}
	for _, mutate := range []func(*passwordhttp.VerificationLocalizationConfig){
		func(c *passwordhttp.VerificationLocalizationConfig) { c.DefaultLocale = "EN" },
		func(c *passwordhttp.VerificationLocalizationConfig) { c.DefaultLocale = "de" },
		func(c *passwordhttp.VerificationLocalizationConfig) { c.Catalogs = nil },
		func(c *passwordhttp.VerificationLocalizationConfig) {
			for i := range c.Catalogs {
				c.Catalogs[i].Messages[0].Template = `{{value "detail" "plain-text"}}`
				c.Catalogs[i].Messages[0].Placeholders = []i18n.ParameterSpec{{Name: "detail", Kind: identity.AttributeString, Context: i18n.ParameterPlainText}}
			}
		},
	} {
		localization := verificationErrorLocalization(t)
		mutate(&localization)
		config.Localization = &localization
		if handler, err := passwordhttp.NewBearerVerificationHandler(config); handler != nil || !errors.Is(err, identityhttp.ErrInvalidInput) {
			t.Fatal("invalid public localization configuration accepted")
		}
	}
}
