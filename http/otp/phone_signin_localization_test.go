package otphttp_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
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

type phoneLocalizedSigninOwner struct {
	*phoneSigninOwner
	mode     string
	retained *otp.SigninResult
}

func (o *phoneLocalizedSigninOwner) ResolveSigninSource(ctx context.Context, r otp.SigninSourceRequest) (otp.SigninSource, error) {
	if strings.HasPrefix(o.mode, "source-") {
		o.sources++
		return otp.SigninSource{}, errors.New(o.mode + " private phone/provider diagnostic")
	}
	return o.phoneSigninOwner.ResolveSigninSource(ctx, r)
}

func (o *phoneLocalizedSigninOwner) Signin(ctx context.Context, r otp.SigninRequest) (otp.SigninResult, error) {
	if o.mode == "panic" {
		panic("private phone/provider diagnostic")
	}
	if o.retained == nil {
		result, err := o.phoneSigninOwner.Signin(ctx, r)
		if err != nil {
			return result, err
		}
		if o.mode == "unknown" {
			result.Issuance.CommitOutcome = identity.CommitOutcomeUnknown
		}
		if o.mode == "replay" {
			result.Issuance.Replayed = true
		}
		o.retained = &result
	} else {
		o.attempts++
	}
	if o.mode == "native-error" {
		return *o.retained, errors.New("private phone/provider diagnostic")
	}
	return *o.retained, nil
}

func phoneFinishRequest(body string) *http.Request {
	r := request(body)
	r.URL.Path = "/v1/phone/signin"
	r.RequestURI = r.URL.RequestURI()
	return r
}

func TestPhoneSigninLocalizationPreservesMachineOutcomeAndCustody(t *testing.T) {
	for _, mode := range []string{"source-absent", "source-disabled", "foreign-source", "foreign-session", "native-error", "unknown", "replay", "panic", "invalid", "origin", "method", "path"} {
		t.Run(mode, func(t *testing.T) {
			c, _, body := fixture(t)
			owner := &phoneLocalizedSigninOwner{phoneSigninOwner: &phoneSigninOwner{t: t, config: c, channel: otp.ChannelSMS, kind: identity.IdentifierPhone}, mode: mode}
			if mode == "foreign-source" {
				owner.channel = otp.ChannelEmail
			}
			if mode == "foreign-session" {
				owner.kind = identity.IdentifierEmail
			}
			c.Service, c.Source = owner, owner
			var baseline map[string]any
			var baselineStatus int
			var baselineHeaders http.Header
			for _, selected := range []bool{false, true} {
				var h http.Handler
				var err error
				if selected {
					h, err = otphttp.NewPhoneSigninHandlerWithLocalization(c, signinLocalization(t))
				} else {
					h, err = otphttp.NewPhoneSigninHandler(c)
				}
				if err != nil {
					t.Fatal(err)
				}
				r := phoneFinishRequest(body)
				r.Header.Set("Accept-Language", "fi-FI,en;q=0.5")
				switch mode {
				case "invalid":
					r.URL.RawQuery = "extra=value"
				case "origin":
					r.Header.Set("Origin", "https://foreign.example")
				case "method":
					r.Method = http.MethodGet
				case "path":
					r.URL.Path = "/v1/otp/signin"
				}
				w := httptest.NewRecorder()
				h.ServeHTTP(w, r)
				var out map[string]any
				if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
					t.Fatal(err)
				}
				if selected {
					if out["message"] != "fi: "+out["error"].(string) || w.Header().Get("Content-Language") != "fi" {
						t.Fatal("missing localized public classification", w.Code, out)
					}
					delete(out, "message")
				} else if out["message"] != nil || w.Header().Get("Content-Language") != "" {
					t.Fatal("default or success gained localization", w.Code, out)
				}
				if selected {
					if w.Code != baselineStatus || !reflect.DeepEqual(out, baseline) {
						t.Fatal("localization changed machine outcome or recovery", baseline, out)
					}
					for _, name := range []string{"Content-Type", "Cache-Control", "X-Content-Type-Options", "Allow", "Retry-After", "Set-Cookie", "X-CSRF-Token"} {
						if w.Header().Get(name) != baselineHeaders.Get(name) {
							t.Fatal("localization changed response header", name)
						}
					}
				} else {
					baseline, baselineStatus, baselineHeaders = out, w.Code, w.Header().Clone()
				}
				failed := w.Code >= 400 || mode == "unknown" && w.Code == http.StatusAccepted && out["commitOutcome"] == "unknown"
				if !failed || out["signedIn"] != false || w.Header().Get("Set-Cookie") != "" || w.Header().Get("X-CSRF-Token") != "" {
					t.Fatal("failure delivered credentials")
				}
				if strings.Contains(w.Body.String(), "private") || strings.Contains(w.Body.String(), "2025550123") {
					t.Fatal("localization exposed diagnostics or phone")
				}
			}
		})
	}
}

func TestPhoneSigninLocalizationNegotiationAndProtectedSourceFailures(t *testing.T) {
	for _, tc := range []struct {
		name      string
		languages []string
		locale    string
	}{
		{"region", []string{"fi-FI,en;q=0.5"}, "fi"}, {"absent", nil, "en"}, {"unsupported", []string{"de"}, "en"},
		{"malformed", []string{"fi;q=broken"}, "en"}, {"repeated", []string{"fi", "en"}, "en"}, {"oversized", []string{strings.Repeat("x", 4097)}, "en"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var protectedBody []byte
			for _, mode := range []string{"source-absent", "source-disabled", "source-expired"} {
				c, _, body := fixture(t)
				owner := &phoneLocalizedSigninOwner{phoneSigninOwner: &phoneSigninOwner{t: t, config: c, channel: otp.ChannelSMS, kind: identity.IdentifierPhone}, mode: mode}
				c.Service, c.Source = owner, owner
				h, err := otphttp.NewPhoneSigninHandlerWithLocalization(c, signinLocalization(t))
				if err != nil {
					t.Fatal(err)
				}
				r := phoneFinishRequest(body)
				r.AddCookie(&http.Cookie{Name: "locale", Value: "fi"})
				for _, language := range tc.languages {
					r.Header.Add("Accept-Language", language)
				}
				w := httptest.NewRecorder()
				h.ServeHTTP(w, r)
				var out map[string]any
				if json.Unmarshal(w.Body.Bytes(), &out) != nil || w.Code != http.StatusServiceUnavailable || out["error"] != "unavailable" || out["message"] != tc.locale+": unavailable" || w.Header().Get("Content-Language") != tc.locale {
					t.Fatal("wrong safe fallback", out)
				}
				if protectedBody != nil && !bytes.Equal(protectedBody, w.Body.Bytes()) {
					t.Fatal("protected source failures are distinguishable")
				}
				protectedBody = bytes.Clone(w.Body.Bytes())
				if owner.attempts != 0 || w.Header().Get("Set-Cookie") != "" || w.Header().Get("X-CSRF-Token") != "" {
					t.Fatal("denied source reached consumption or credentials")
				}
			}
		})
	}
}

func TestPhoneSigninLocalizationFreshCredentialsAndRealRateDenial(t *testing.T) {
	c, _, body := fixture(t)
	owner := &phoneSigninOwner{t: t, config: c, channel: otp.ChannelSMS, kind: identity.IdentifierPhone}
	c.Service, c.Source = owner, owner
	h, err := otphttp.NewPhoneSigninHandlerWithLocalization(c, signinLocalization(t))
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 11; i++ {
		r := phoneFinishRequest(body)
		r.Header.Set("Accept-Language", "fi")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		var out map[string]any
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		if i < 10 {
			if w.Code != http.StatusOK || out["signedIn"] != true || out["message"] != nil || w.Header().Get("Content-Language") != "" || len(w.Result().Cookies()) != 1 || w.Header().Get("X-CSRF-Token") == "" {
				t.Fatal("phone success acquired localization or lost fresh credentials", w.Code, out)
			}
		} else if w.Code != http.StatusTooManyRequests || out["error"] != "rate_limited" || out["message"] != "fi: rate_limited" || w.Header().Get("Retry-After") != "60" || w.Header().Get("Set-Cookie") != "" || w.Header().Get("X-CSRF-Token") != "" || owner.attempts != 10 || owner.sources != 11 {
			t.Fatal("localized phone denial changed rate admission or credential custody", w.Code, out)
		}
	}
}

func TestPhoneSigninFeatureLocalizationKeepsRouterWireAndSiblings(t *testing.T) {
	f := phoneFeatureLocalizationSetup(t)
	_, _, body := fixture(t)
	owner := &phoneLocalizedSigninOwner{phoneSigninOwner: f.owner}
	f.signin.Service, f.signin.Source = owner, owner
	var observed bool
	selected, err := otphttp.NewPhoneSigninFeatureWithLocalizationAndMiddleware(f.send, f.signin, f.recovery, signinLocalization(t), []identityhttp.MiddlewareDescriptor{hook(identityhttp.MiddlewareAfterHandler, func(w http.ResponseWriter, r *http.Request, next http.Handler) {
		if state, ok := identityhttp.PipelineValue[otphttp.SigninState](r); ok {
			_, observed = state.Attempt()
		}
		next.ServeHTTP(w, r)
	})})
	if err != nil {
		t.Fatal(err)
	}
	baseline, err := otphttp.NewPhoneSigninFeature(f.send, f.signin, f.recovery)
	if err != nil {
		t.Fatal(err)
	}
	for _, i := range []int{0, 2} {
		if !bytes.Equal(selected.Operations()[i].Wire.Definition, baseline.Operations()[i].Wire.Definition) {
			t.Fatal("signin selection changed Send or recovery wire")
		}
		for _, feature := range []identityhttp.Feature{baseline, selected} {
			op := feature.Operations()[i]
			r := phoneFinishRequest(body)
			r.URL.Path = op.Route.Path
			r.URL.RawQuery = "extra=value"
			r.Header.Set("Accept-Language", "fi")
			w := httptest.NewRecorder()
			op.Handler.ServeHTTP(w, r)
			if w.Code != http.StatusBadRequest || strings.Contains(w.Body.String(), `"message"`) || w.Header().Get("Content-Language") != "" {
				t.Fatal("signin selection localized sibling")
			}
		}
	}
	for selectedIndex, feature := range []identityhttp.Feature{baseline, selected} {
		ops, err := identityhttp.NewOperationDescriptors(identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
		if err != nil {
			t.Fatal(err)
		}
		h, document, err := identityhttp.NewRouter(identityhttp.TransportPolicy{Network: f.signin.Network, HandlerTimeout: f.signin.MaximumDuration, Document: identityhttp.DocumentConfig{Title: "Phone", Version: "1"}}, ops, []identityhttp.MiddlewareDescriptor{hook(identityhttp.MiddlewareBeforeAuth, func(w http.ResponseWriter, r *http.Request, next http.Handler) { next.ServeHTTP(w, r) })})
		if err != nil {
			t.Fatal(err)
		}
		parsed, err := openapi.ParseJSON(context.Background(), bytes.NewReader(document.JSON()), parse.DefaultLimits())
		if err != nil {
			t.Fatal(err)
		}
		for _, mode := range []string{"failure", "success", "router-origin"} {
			originDenied := mode == "router-origin"
			owner.mode, owner.retained = "native-error", nil
			if mode == "success" {
				owner.mode = "success"
			}
			r := phoneFinishRequest(body)
			r.Header.Set("Accept-Language", "fi")
			if originDenied {
				r.Header.Set("Origin", "https://foreign.example")
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			media, response := "application/json", w.Body.Bytes()
			if mode == "success" {
				var out map[string]any
				if json.Unmarshal(response, &out) != nil || w.Code != http.StatusOK || out["signedIn"] != true || out["message"] != nil || w.Header().Get("Content-Language") != "" || w.Header().Get("Set-Cookie") == "" || w.Header().Get("X-CSRF-Token") == "" {
					t.Fatal("router lost successful phone credential custody", selectedIndex, w.Code, out)
				}
			}
			if mode == "failure" {
				var out map[string]any
				if json.Unmarshal(response, &out) != nil || w.Code != http.StatusServiceUnavailable || out["error"] != "unavailable" || (out["message"] != nil) != (selectedIndex == 1) || w.Header().Get("Set-Cookie") != "" || w.Header().Get("X-CSRF-Token") != "" {
					t.Fatal("router lost selected public failure or guarded credentials", out)
				}
				if selectedIndex == 1 && (out["message"] != "fi: unavailable" || w.Header().Get("Content-Language") != "fi") {
					t.Fatal("router rebinding lost selected locale", out)
				}
			}
			if originDenied {
				media = "text/plain"
				if string(response) != "identity.http.origin_denied\n" || w.Header().Get("Content-Language") != "" {
					t.Fatal("router denial localized")
				}
				response, _ = json.Marshal(string(response))
			}
			node := parsed.Raw()
			for _, key := range []string{"paths", "/v1/phone/signin", "post", "responses", strconv.Itoa(w.Code), "content", media, "schema"} {
				var ok bool
				node, ok = node.Lookup(key)
				if !ok {
					t.Fatal("missing actual response schema", key)
				}
			}
			instance, err := parse.JSON(context.Background(), bytes.NewReader(response), parse.DefaultLimits())
			if err != nil {
				t.Fatal(err)
			}
			report, err := validate.SchemaInstance(context.Background(), parsed, node, instance, validate.InstanceOptions{Direction: validate.DirectionResponse})
			if err != nil || !report.Valid() {
				t.Fatal("actual response violates selected schema", err)
			}
		}
	}
	if !observed {
		t.Fatal("router rebinding lost typed phone signin middleware")
	}
	invalid := signinLocalization(t)
	invalid.Catalogs = nil
	if _, err := otphttp.NewPhoneSigninFeatureWithLocalization(f.send, f.signin, f.recovery, invalid); !errors.Is(err, identityhttp.ErrInvalidInput) {
		t.Fatal("invalid catalog selected", err)
	}
}

func TestPhoneSigninFeatureSendAndSigninLocalizationCoexist(t *testing.T) {
	f := phoneFeatureLocalizationSetup(t)
	feature, err := otphttp.NewPhoneSigninFeatureWithSendAndSigninLocalization(f.send, f.signin, f.recovery, sendLocalization(t), signinLocalization(t))
	if err != nil {
		t.Fatal(err)
	}
	ops, err := identityhttp.NewOperationDescriptors(identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
	if err != nil {
		t.Fatal(err)
	}
	h, _, err := identityhttp.NewRouter(identityhttp.TransportPolicy{Network: f.signin.Network, HandlerTimeout: f.signin.MaximumDuration, Document: identityhttp.DocumentConfig{Title: "Phone", Version: "1"}}, ops, nil)
	if err != nil {
		t.Fatal("combined selection duplicated routes or wire components", err)
	}
	for _, operation := range feature.Operations() {
		r := phoneFinishRequest(`{}`)
		r.URL.Path = operation.Route.Path
		r.RequestURI = r.URL.RequestURI()
		r.Header.Set("Accept-Language", "fi")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		var out map[string]any
		if json.Unmarshal(w.Body.Bytes(), &out) != nil || w.Code != http.StatusBadRequest || out["error"] != "invalid_request" || w.Header().Get("Set-Cookie") != "" || w.Header().Get("X-CSRF-Token") != "" {
			t.Fatal("combined localization changed machine denial or credentials", operation.Route.Path, w.Code, out)
		}
		localized := operation.Route.Path != "/v1/phone/signin/recover"
		if (out["message"] != nil) != localized || (w.Header().Get("Content-Language") == "fi") != localized || localized && out["message"] != "fi: invalid_request" {
			t.Fatal("combined selection lost an independently selected translation or translated recovery", operation.Route.Path, out)
		}
	}
	if f.owner.sends != 0 || f.owner.sources != 0 || f.owner.attempts != 0 || f.history.calls != 0 {
		t.Fatal("combined public input denial entered native owners")
	}
}
