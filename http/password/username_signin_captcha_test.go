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
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	passwordhttp "github.com/faustbrian/go-identity/http/password"
	"github.com/faustbrian/go-identity/password"
	"github.com/faustbrian/go-identity/session"
	"github.com/faustbrian/go-identity/username"
)

func newUsernameSigninCaptcha(t *testing.T) (*changeFixture, passwordhttp.SigninConfig, *signinCaptchaWork, *http.Request) {
	t.Helper()
	f, c, work, request := newSigninCaptcha(t)
	query, flow, err := work.result.Recovery.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	query.OperationID = "identity.username.signin"
	work.result.Recovery, err = password.NewSigninRecovery(query, flow)
	if err != nil {
		t.Fatal(err)
	}
	work.canonical = "strasse"
	request.URL.Path, request.RequestURI = "/v1/username/signin", "/v1/username/signin"
	return f, c, work, request
}

func usernameSigninCaptchaBody(field string) string {
	return `{"flowID":"AQEBAQEBAQEBAQEBAQEBAQ","username":"Straße","password":" synthetic-password ","callbackURL":""` + field + `}`
}

func usernameSigninCaptchaDocument(t *testing.T, c passwordhttp.UsernameFeatureConfig, selected bool) (http.Handler, []byte) {
	t.Helper()
	var feature identityhttp.Feature
	var err error
	if selected {
		feature, err = passwordhttp.NewUsernameFeatureWithSigninCaptcha(c)
	} else {
		feature, err = passwordhttp.NewUsernameFeature(c)
	}
	if err != nil || feature.ID() != "identity/username" {
		t.Fatal("username CAPTCHA feature construction", err)
	}
	handler, document, err := identityhttp.NewDocumentedHandler(t.Context(), identityhttp.DocumentConfig{Title: "Username signin CAPTCHA", Version: "1"}, identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
	if err != nil {
		t.Fatal("username CAPTCHA composition", err)
	}
	return handler, document.JSON()
}

func TestUsernameSigninCaptchaPreservesOriginalInputAndFreshOnlyDelivery(t *testing.T) {
	const token = " synthetic-username-provider-response \t"
	encoded, err := json.Marshal(token)
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"fresh", "denied", "native error", "cancelled", "replayed", "unknown"} {
		t.Run(mode, func(t *testing.T) {
			f, c, work, request := newUsernameSigninCaptcha(t)
			want := http.StatusServiceUnavailable
			if mode == "denied" {
				want = http.StatusForbidden
			} else if mode != "unknown" {
				signinIssuance(t, f, c, work.signinWork)
			}
			switch mode {
			case "fresh":
				want = http.StatusOK
			case "native error":
				work.err = errors.New(token)
			case "cancelled":
				ctx, cancel := context.WithCancel(request.Context())
				defer cancel()
				request, work.cancel = request.WithContext(ctx), cancel
			case "replayed":
				work.result.Issuance.Replayed = true
				work.result.Issuance.Token = session.Token{}
				work.result.CSRFToken = session.CSRFToken{}
				work.result.Issuance.Cookie = http.Cookie{}
			case "unknown":
				work.result.Issuance.CommitOutcome = identity.CommitOutcomeUnknown
			}
			handler, _ := usernameSigninCaptchaDocument(t, passwordhttp.UsernameFeatureConfig{Signin: &c}, true)
			if work.reads != 0 || work.calls != 0 || f.rate.calls != 0 {
				t.Fatal("username CAPTCHA construction performed native IO")
			}
			request.Body = signupBody(request, usernameSigninCaptchaBody(`,"captchaToken":`+string(encoded)))
			out := httptest.NewRecorder()
			handler.ServeHTTP(out, request)
			if out.Code != want || work.captchaCalls != 1 || work.ordinaryCalls != 0 || work.reads != 1 || f.rate.calls != 2 {
				t.Fatalf("username CAPTCHA dispatch: status %d, want %d", out.Code, want)
			}
			if work.token != token || work.rawPassword != " synthetic-password " || work.last.Identifier != "Straße" || work.last.PreAuthID != "AQEBAQEBAQEBAQEBAQEBAQ" || work.last.TenantID != "tenant-a" || work.last.Cookie.Token() != f.wire || work.last.Device == "" || work.last.Network != "198.51.100.7" || work.last.Origin != string(c.Origin) || work.last.Caller.Request.Action != "identity.username.signin" || work.last.Caller.Request.Resource.ID != "identity.username.signin" || work.last.Remember.Choice() != session.BrowserSession {
				t.Fatal("username CAPTCHA changed original input, browser custody or action")
			}
			if work.last.Password.Len() != 0 || len(work.borrowed) != len(token) || !bytes.Equal(work.borrowed, make([]byte, len(token))) {
				t.Fatal("username CAPTCHA retained password or borrowed provider bytes")
			}
			if strings.Contains(out.Body.String(), "captchaToken") || strings.Contains(out.Body.String(), "synthetic-username-provider-response") || strings.Contains(out.Body.String(), "synthetic-password") || strings.Contains(out.Body.String(), "Straße") || out.Header().Get("X-MFA-Token") != "" {
				t.Fatal("username CAPTCHA disclosed input or enabled continuation")
			}
			cookies := out.Result().Cookies()
			if mode == "fresh" {
				if len(cookies) != 1 || cookies[0].Name != "__Host-identity_session" || !cookies[0].Secure || !cookies[0].HttpOnly || cookies[0].Path != "/" || cookies[0].Domain != "" || cookies[0].SameSite != http.SameSiteLaxMode || cookies[0].MaxAge != 0 || !cookies[0].Expires.IsZero() {
					t.Fatal("username CAPTCHA changed original session cookie policy")
				}
				if _, err := session.ParseToken(cookies[0].Value); err != nil {
					t.Fatal("username CAPTCHA delivered invalid session custody")
				}
				if _, err := session.ParseCSRFToken(out.Header().Get("X-CSRF-Token")); err != nil {
					t.Fatal("username CAPTCHA omitted original synchronizer")
				}
			} else if len(cookies) != 0 || out.Header().Get("X-CSRF-Token") != "" {
				t.Fatal("username CAPTCHA failure delivered credentials")
			}
		})
	}
}

func TestUsernameSigninCaptchaClosedInputAndExplicitSelection(t *testing.T) {
	for _, tc := range []struct {
		name, field        string
		selected, accepted bool
	}{
		{"missing", "", true, false},
		{"null", `,"captchaToken":null`, true, false},
		{"empty", `,"captchaToken":""`, true, false},
		{"type", `,"captchaToken":true`, true, false},
		{"duplicate", `,"captchaToken":"a","captchaToken":"b"`, true, false},
		{"unknown", `,"captchaToken":"a","target":"other"`, true, false},
		{"email alternative", `,"captchaToken":"a","identifier":"person@example.test"`, true, false},
		{"phone alternative", `,"captchaToken":"a","phoneNumber":"+12025550123"`, true, false},
		{"one byte", `,"captchaToken":"a"`, true, true},
		{"remember", `,"captchaToken":"a","remember":false`, true, true},
		{"8192 UTF-8 bytes", `,"captchaToken":"` + strings.Repeat("é", 4096) + `"`, true, true},
		{"over byte bound", `,"captchaToken":"` + strings.Repeat("é", 4097) + `"`, true, false},
		{"ordinary", "", false, true},
		{"unselected input", `,"captchaToken":"a"`, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, c, work, request := newUsernameSigninCaptcha(t)
			handler, document := usernameSigninCaptchaDocument(t, passwordhttp.UsernameFeatureConfig{Signin: &c}, tc.selected)
			request.Body = signupBody(request, usernameSigninCaptchaBody(tc.field))
			out := httptest.NewRecorder()
			handler.ServeHTTP(out, request)
			want := http.StatusBadRequest
			if tc.accepted {
				want = http.StatusForbidden
			}
			if out.Code != want {
				t.Fatalf("username CAPTCHA input: status %d, want %d", out.Code, want)
			}
			if !tc.accepted && (work.calls != 0 || work.reads != 0 || f.rate.calls != 0) {
				t.Fatal("invalid username CAPTCHA input reached native admission")
			}
			if tc.accepted && (work.calls != 1 || work.reads != 1 || f.rate.calls != 2 || tc.selected && (work.captchaCalls != 1 || work.ordinaryCalls != 0) || !tc.selected && (work.captchaCalls != 0 || work.ordinaryCalls != 1)) {
				t.Fatal("username CAPTCHA selection changed native dispatch")
			}
			var doc struct {
				Paths map[string]map[string]struct {
					OperationID string
					RequestBody struct {
						Content map[string]struct {
							Schema struct {
								AdditionalProperties *bool
								Required             []string
								Properties           map[string]struct {
									Type                 string
									WriteOnly            bool
									MinLength, MaxLength int
								}
							}
						}
					}
					Responses json.RawMessage
				}
			}
			if err := json.Unmarshal(document, &doc); err != nil {
				t.Fatal(err)
			}
			op := doc.Paths["/v1/username/signin"]["post"]
			schema := op.RequestBody.Content["application/json"].Schema
			field, present := schema.Properties["captchaToken"]
			if len(doc.Paths) != 1 || op.OperationID != "identity.username.signin" || schema.AdditionalProperties == nil || *schema.AdditionalProperties || present != tc.selected || slices.Contains(schema.Required, "captchaToken") != tc.selected || !slices.Contains(schema.Required, "username") || schema.Properties["identifier"].Type != "" || schema.Properties["phoneNumber"].Type != "" {
				t.Fatal("username CAPTCHA changed route, closed schema or primary identifier")
			}
			if tc.selected && (field.Type != "string" || !field.WriteOnly || field.MinLength != 1 || field.MaxLength != 8192) || strings.Contains(string(op.Responses), "captchaToken") {
				t.Fatal("username CAPTCHA wire lost bounded write-only token custody")
			}
		})
	}
}

func TestUsernameSigninCaptchaRetainsBrowserAndRateAdmission(t *testing.T) {
	for _, denied := range []string{"HTTPS", "origin", "flow", "device", "callback", "rate", "source"} {
		t.Run(denied, func(t *testing.T) {
			f, c, work, request := newUsernameSigninCaptcha(t)
			handler, _ := usernameSigninCaptchaDocument(t, passwordhttp.UsernameFeatureConfig{Signin: &c}, true)
			body := usernameSigninCaptchaBody(`,"captchaToken":"synthetic-response"`)
			want, reads, rates := http.StatusBadRequest, 0, 0
			switch denied {
			case "HTTPS":
				request.TLS = nil
				request.URL.Scheme = "http"
				want = http.StatusForbidden
			case "origin":
				request.Header.Set("Origin", "https://foreign.example")
				want = http.StatusForbidden
			case "flow", "device":
				cookies := request.Cookies()
				request.Header.Del("Cookie")
				for _, cookie := range cookies {
					if denied == "flow" && cookie.Name != "__Host-identity_flow" || denied == "device" && cookie.Name != "__Host-identity_device" {
						request.AddCookie(cookie)
					}
				}
			case "callback":
				body = strings.Replace(body, `"callbackURL":""`, `"callbackURL":"https://foreign.example"`, 1)
			case "rate":
				f.rate.fail = true
				want, rates = http.StatusServiceUnavailable, 1
			case "source":
				work.sourceErr = identity.ForbiddenError{}
				want, reads, rates = http.StatusServiceUnavailable, 1, 1
			}
			request.Body = signupBody(request, body)
			out := httptest.NewRecorder()
			handler.ServeHTTP(out, request)
			if out.Code != want || work.captchaCalls != 0 || work.ordinaryCalls != 0 || work.reads != reads || f.rate.calls != rates || len(out.Result().Cookies()) != 0 || out.Header().Get("X-CSRF-Token") != "" {
				t.Fatalf("username CAPTCHA admission: status %d, want %d", out.Code, want)
			}
		})
	}
}

func TestUsernameSigninCaptchaRequiresSameOwnerAndKeepsSiblingSelections(t *testing.T) {
	_, c, work, _ := newUsernameSigninCaptcha(t)
	ordinary, typedNil, continuation := c, c, c
	ordinary.Service = work.signinWork
	var absent *signinCaptchaWork
	typedNil.Service = absent
	continuation.MFAContinuation = true
	for _, config := range []passwordhttp.UsernameFeatureConfig{{}, {Signin: &ordinary}, {Signin: &typedNil}} {
		feature, err := passwordhttp.NewUsernameFeatureWithSigninCaptcha(config)
		if !errors.Is(err, identityhttp.ErrInvalidInput) || feature.ID() != "" {
			t.Fatal("username CAPTCHA accepted a missing or ordinary-only owner")
		}
	}
	// A CAPTCHA-verified username attempt for an enrolled account continues to MFA.
	if feature, err := passwordhttp.NewUsernameFeatureWithSigninCaptcha(passwordhttp.UsernameFeatureConfig{Signin: &continuation}); err != nil || feature.ID() == "" {
		t.Fatal("username CAPTCHA refused its MFA continuation", err)
	}
	sf, signup, signupWork, device := newSignup(t)
	query, flow, err := signupWork.result.Recovery.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	query.OperationID = "identity.username.signup"
	signupWork.result.Recovery, err = password.NewSignupRecovery(query, flow)
	if err != nil {
		t.Fatal(err)
	}
	availableWork := &availableWork{out: username.AvailabilityResult{Available: true}}
	available := passwordhttp.UsernameAvailabilityConfig{Network: c.Network, Service: availableWork, MaximumDuration: time.Second}
	_, renameWork, rename, renameRequest := renameFixture(t)
	handler, document := usernameSigninCaptchaDocument(t, passwordhttp.UsernameFeatureConfig{Signin: &c, Signup: &signup, Available: &available, Rename: &rename}, true)
	request := signupRequest(sf, device)
	request.URL.Path, request.RequestURI = "/v1/username/signup", "/v1/username/signup"
	request.Body = signupBody(request, `{"flowID":"AQEBAQEBAQEBAQEBAQEBAQ","email":"person@EXAMPLE.test","username":"Straße","password":" synthetic-password ","callbackURL":""}`)
	out := httptest.NewRecorder()
	handler.ServeHTTP(out, request)
	if out.Code != http.StatusOK || signupWork.calls != 1 {
		t.Fatal("username signin CAPTCHA changed ordinary sibling signup", out.Code)
	}
	request = httptest.NewRequest(http.MethodGet, "https://tenant.example/v1/username/available?username=valid", nil)
	request.RequestURI, request.RemoteAddr = request.URL.RequestURI(), "198.51.100.7:1234"
	out = httptest.NewRecorder()
	handler.ServeHTTP(out, request)
	if out.Code != http.StatusOK || availableWork.calls != 1 {
		t.Fatal("username signin CAPTCHA changed advisory availability", out.Code)
	}
	out = httptest.NewRecorder()
	handler.ServeHTTP(out, renameRequest)
	if out.Code != http.StatusForbidden || renameWork.calls != 1 {
		t.Fatal("username signin CAPTCHA changed original rename", out.Code)
	}
	var doc struct {
		Paths map[string]map[string]json.RawMessage
	}
	if json.Unmarshal(document, &doc) != nil || len(doc.Paths) != 4 || strings.Contains(string(doc.Paths["/v1/username/signup"]["post"]), "captchaToken") || strings.Contains(string(doc.Paths["/v1/username/available"]["get"]), "captchaToken") || strings.Contains(string(doc.Paths["/v1/username/update"]["post"]), "captchaToken") {
		t.Fatal("username signin CAPTCHA changed sibling wire selection")
	}
}
