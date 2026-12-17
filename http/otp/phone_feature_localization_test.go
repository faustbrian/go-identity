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
	"strconv"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	otphttp "github.com/faustbrian/go-identity/http/otp"
	"github.com/faustbrian/go-identity/otp"
	openapi "github.com/faustbrian/go-openapi/v2"
	"github.com/faustbrian/go-openapi/v2/parse"
	"github.com/faustbrian/go-openapi/v2/validate"
)

type phoneFeatureLocalizationFixture struct {
	send     otphttp.PhoneSigninSendConfig
	signin   otphttp.SigninConfig
	recovery otphttp.SigninRecoveryConfig
	owner    *phoneSigninOwner
	history  *phoneHistoryOwner
	request  *http.Request
}

func phoneFeatureLocalizationSetup(t *testing.T) phoneFeatureLocalizationFixture {
	t.Helper()
	send, owner, r := phoneSendLocalizationFixture(t)
	signin, _, _ := fixture(t)
	owner.config, owner.channel, owner.kind = signin, otp.ChannelSMS, identity.IdentifierPhone
	signin.Service, signin.Source = owner, owner
	recovery, _, _, original := recoveryFixture(t)
	history := &phoneHistoryOwner{t: t, result: original}
	recovery.Service = history
	return phoneFeatureLocalizationFixture{send: send, signin: signin, recovery: recovery, owner: owner, history: history, request: r}
}

func TestPhoneSigninFeatureSendLocalizationProjection(t *testing.T) {
	for _, mode := range []string{"finnish", "unsupported", "malformed", "missing-translation", "success", "router-origin"} {
		t.Run(mode, func(t *testing.T) {
			f := phoneFeatureLocalizationSetup(t)
			config := sendLocalization(t)
			f.owner.send.Outcome = identity.CommitOutcomeUnknown
			if mode == "success" {
				f.owner.send.Outcome = identity.CommitOutcomeCommitted
			}
			if mode == "missing-translation" {
				config.Catalogs[1].Messages = config.Catalogs[1].Messages[:1]
			}
			var baselineBody []byte
			var baselineStatus int
			var baselineHeaders http.Header
			var baselineOperations []identityhttp.OperationDescriptor
			for _, selected := range []bool{false, true} {
				var feature identityhttp.Feature
				var err error
				if selected {
					feature, err = otphttp.NewPhoneSigninFeatureWithSendLocalization(f.send, f.signin, f.recovery, config)
				} else {
					feature, err = otphttp.NewPhoneSigninFeature(f.send, f.signin, f.recovery)
				}
				if err != nil {
					t.Fatal(err)
				}
				operations := feature.Operations()
				if len(operations) != 3 {
					t.Fatal("localization changed selected operations")
				}
				if selected {
					for i := 1; i < len(operations); i++ {
						if !bytes.Equal(operations[i].Wire.Definition, baselineOperations[i].Wire.Definition) || !reflect.DeepEqual(operations[i].Wire.SecuritySchemes, baselineOperations[i].Wire.SecuritySchemes) {
							t.Fatal("Send localization changed sibling signin/recovery wire")
						}
					}
				} else {
					baselineOperations = operations
				}
				ops, err := identityhttp.NewOperationDescriptors(identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
				if err != nil {
					t.Fatal(err)
				}
				h, document, err := identityhttp.NewRouter(identityhttp.TransportPolicy{Network: f.send.Network, HandlerTimeout: f.send.MaximumDuration, Document: identityhttp.DocumentConfig{Title: "Phone", Version: "1"}}, ops, []identityhttp.MiddlewareDescriptor{hook(identityhttp.MiddlewareAfterHandler, func(w http.ResponseWriter, r *http.Request, next http.Handler) { next.ServeHTTP(w, r) })})
				if err != nil {
					t.Fatal(err)
				}
				parsed, err := openapi.ParseJSON(context.Background(), bytes.NewReader(document.JSON()), parse.DefaultLimits())
				if err != nil {
					t.Fatal(err)
				}
				var definition map[string]any
				if err := json.Unmarshal(operations[0].Wire.Definition, &definition); err != nil {
					t.Fatal(err)
				}
				languageParameter := false
				for _, raw := range definition["parameters"].([]any) {
					parameter := raw.(map[string]any)
					if parameter["name"] == "Accept-Language" {
						languageParameter = true
						if parameter["in"] != "header" || parameter["required"] == true || strings.Contains(parameter["description"].(string), "email") {
							t.Fatal("phone Send advertises an incorrect locale input")
						}
					}
				}
				if languageParameter != selected {
					t.Fatal("locale input is not confined to selected Send")
				}
				r := f.request.Clone(t.Context())
				r.Body = io.NopCloser(strings.NewReader(phoneSendLocalizationBody))
				r.Header.Set("Accept-Language", "fi")
				wantLocale := "fi"
				if mode == "unsupported" {
					r.Header.Set("Accept-Language", "de")
				}
				if mode == "malformed" {
					r.Header.Set("Accept-Language", "fi;q=broken")
				}
				if mode == "unsupported" || mode == "malformed" || mode == "missing-translation" {
					wantLocale = "en"
				}
				if mode == "router-origin" {
					r.Header.Set("Origin", "https://foreign.example")
				}
				w := httptest.NewRecorder()
				h.ServeHTTP(w, r)
				media, response := "application/json", w.Body.Bytes()
				localized := selected && mode != "success" && mode != "router-origin"
				if mode == "router-origin" {
					media = "text/plain"
					if w.Code != http.StatusForbidden || string(response) != "identity.http.origin_denied\n" || w.Header().Get("Content-Language") != "" {
						t.Fatal("shared-router origin denial was localized")
					}
					response, _ = json.Marshal(string(response))
				} else {
					var out map[string]any
					if err := json.Unmarshal(response, &out); err != nil {
						t.Fatal(err)
					}
					if localized {
						if w.Code != http.StatusServiceUnavailable || out["message"] != wantLocale+": unavailable" || w.Header().Get("Content-Language") != wantLocale {
							t.Fatal("combined phone feature lost selected locale or fallback", out)
						}
						delete(out, "message")
					} else if out["message"] != nil || w.Header().Get("Content-Language") != "" {
						t.Fatal("default feature or success acquired localization")
					}
					if selected {
						var baseline map[string]any
						if json.Unmarshal(baselineBody, &baseline) != nil || !reflect.DeepEqual(out, baseline) || w.Code != baselineStatus {
							t.Fatal("localization changed command/status/commitment or success")
						}
						for _, header := range []string{"Cache-Control", "Content-Type", "X-Content-Type-Options", "Retry-After"} {
							if w.Header().Get(header) != baselineHeaders.Get(header) {
								t.Fatal("localization changed a machine response header", header)
							}
						}
						if mode == "success" && !bytes.Equal(w.Body.Bytes(), baselineBody) {
							t.Fatal("successful Send response changed bytes")
						}
					} else {
						baselineBody, baselineStatus, baselineHeaders = bytes.Clone(response), w.Code, w.Header().Clone()
					}
				}
				node := parsed.Raw()
				for _, key := range []string{"paths", "/v1/phone/send-signin", "post", "responses", strconv.Itoa(w.Code), "content", media, "schema"} {
					var ok bool
					node, ok = node.Lookup(key)
					if !ok {
						t.Fatal("missing actual phone response schema", key)
					}
				}
				instance, err := parse.JSON(context.Background(), bytes.NewReader(response), parse.DefaultLimits())
				if err != nil {
					t.Fatal(err)
				}
				report, err := validate.SchemaInstance(context.Background(), parsed, node, instance, validate.InstanceOptions{Direction: validate.DirectionResponse})
				if err != nil || !report.Valid() {
					t.Fatal("actual selected/default response violates phone schema", err)
				}
				if media == "application/json" {
					var candidate map[string]any
					if err := json.Unmarshal(response, &candidate); err != nil {
						t.Fatal(err)
					}
					if candidate == nil {
						t.Fatal("selected Send JSON response is not an object")
					}
					candidate["message"] = "public text"
					data, _ := json.Marshal(candidate)
					instance, _ = parse.JSON(context.Background(), bytes.NewReader(data), parse.DefaultLimits())
					report, err = validate.SchemaInstance(context.Background(), parsed, node, instance, validate.InstanceOptions{})
					if err != nil || report.Valid() != localized {
						t.Fatal("message must be confined to selected Send JSON errors")
					}
				}
				if w.Header().Get("Set-Cookie") != "" || w.Header().Get("X-CSRF-Token") != "" || strings.Contains(w.Body.String(), "2025550123") || strings.Contains(w.Body.String(), "AQEBAQEBAQEBAQEBAQEBAQ") {
					t.Fatal("Send feature disclosed phone/flow or authentication credentials")
				}
			}
			wantSends := 2
			if mode == "router-origin" {
				wantSends = 0
			}
			if f.owner.sends != wantSends || f.owner.sources != 0 || f.owner.attempts != 0 || f.history.calls != 0 {
				t.Fatal("feature localization changed native dispatch or consumed credentials")
			}
		})
	}
}

func TestPhoneSigninFeatureSendLocalizationKeepsTypedMiddlewareAndSiblings(t *testing.T) {
	f := phoneFeatureLocalizationSetup(t)
	var observed bool
	middleware := []identityhttp.MiddlewareDescriptor{hook(identityhttp.MiddlewareAfterHandler, func(w http.ResponseWriter, r *http.Request, next http.Handler) {
		if state, ok := identityhttp.PipelineValue[otphttp.SendState](r); ok {
			out, attempted := state.Attempt()
			observed = attempted && out.CommitOutcome == "unknown" && out.CommandID == f.owner.send.CommandID
		}
		next.ServeHTTP(w, r)
	})}
	f.owner.send.Outcome = identity.CommitOutcomeUnknown
	selected, err := otphttp.NewPhoneSigninFeatureWithSendLocalizationAndMiddleware(f.send, f.signin, f.recovery, sendLocalization(t), middleware)
	if err != nil {
		t.Fatal(err)
	}
	baseline, err := otphttp.NewPhoneSigninFeature(f.send, f.signin, f.recovery)
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	r := f.request.Clone(t.Context())
	r.Body = io.NopCloser(strings.NewReader(phoneSendLocalizationBody))
	r.Header.Set("Accept-Language", "fi")
	selected.Operations()[0].Handler.ServeHTTP(w, r)
	if w.Code != http.StatusServiceUnavailable || !observed || !strings.Contains(w.Body.String(), `"message":"fi: unavailable"`) {
		t.Fatal("selected feature lost real Send middleware or localized projection")
	}
	for i := 1; i < 3; i++ {
		var original []byte
		for _, feature := range []identityhttp.Feature{baseline, selected} {
			op := feature.Operations()[i]
			r := f.request.Clone(t.Context())
			r.URL.Path, r.URL.RawQuery = op.Route.Path, "unexpected=value"
			r.Header.Set("Accept-Language", "fi")
			w := httptest.NewRecorder()
			op.Handler.ServeHTTP(w, r)
			if w.Code != 400 || w.Header().Get("Content-Language") != "" || strings.Contains(w.Body.String(), `"message"`) {
				t.Fatal("Send opt-in changed sibling failure")
			}
			if original != nil && !bytes.Equal(original, w.Body.Bytes()) {
				t.Fatal("sibling machine-only error changed bytes")
			}
			original = bytes.Clone(w.Body.Bytes())
		}
	}
	invalid := sendLocalization(t)
	invalid.Catalogs = nil
	if _, err := otphttp.NewPhoneSigninFeatureWithSendLocalization(f.send, f.signin, f.recovery, invalid); !errors.Is(err, identityhttp.ErrInvalidInput) {
		t.Fatal("combined feature accepted invalid localization", err)
	}
}
