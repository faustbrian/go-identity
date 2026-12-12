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

	identityhttp "github.com/faustbrian/go-identity/http"
	passwordhttp "github.com/faustbrian/go-identity/http/password"
	"github.com/faustbrian/go-identity/password"
	"github.com/faustbrian/go-identity/session"
)

type signinCaptchaWork struct {
	*signinWork
	captchaCalls, ordinaryCalls int
	token, rawPassword          string
	borrowed                    []byte
}

func (s *signinCaptchaWork) Signin(ctx context.Context, r password.SigninRequest) (password.SigninResult, error) {
	s.ordinaryCalls++
	return s.signinWork.Signin(ctx, r)
}

func (s *signinCaptchaWork) SigninWithCaptcha(ctx context.Context, r password.SigninRequest, token []byte) (password.SigninResult, error) {
	s.captchaCalls++
	s.token, s.borrowed = string(token), token
	if err := r.Password.Use(func(raw []byte) error {
		s.rawPassword = string(raw)
		return nil
	}); err != nil {
		return password.SigninResult{}, err
	}
	return s.signinWork.Signin(ctx, r)
}

func newSigninCaptcha(t *testing.T) (*changeFixture, passwordhttp.SigninConfig, *signinCaptchaWork, *http.Request) {
	t.Helper()
	f, c, base, device := newSignin(t)
	work := &signinCaptchaWork{signinWork: base}
	c.Service = work
	c.Network.Limits.MaximumBodyBytes = 16 << 10
	c.Network.Limits.MaximumDecodedBytes = 16 << 10
	return f, c, work, signinRequest(f, device)
}

func signinCaptchaBody(field string) string {
	return `{"flowID":"AQEBAQEBAQEBAQEBAQEBAQ","identifier":"person@EXAMPLE.test","password":" synthetic-password ","callbackURL":""` + field + `}`
}

func signinCaptchaDocument(t *testing.T, c passwordhttp.SigninConfig, selected bool) (http.Handler, []byte) {
	t.Helper()
	config := passwordhttp.FeatureConfig{Signin: &c}
	var feature identityhttp.Feature
	var err error
	if selected {
		feature, err = passwordhttp.NewFeatureWithSigninCaptcha(config)
	} else {
		feature, err = passwordhttp.NewFeature(config)
	}
	if err != nil || feature.ID() != "identity/password" {
		t.Fatal("signin CAPTCHA feature construction", err)
	}
	h, doc, err := identityhttp.NewDocumentedHandler(context.Background(), identityhttp.DocumentConfig{Title: "Signin CAPTCHA", Version: "1"}, identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
	if err != nil || len(doc.Operations()) != 1 {
		t.Fatal("signin CAPTCHA composition", err)
	}
	return h, doc.JSON()
}

func TestSigninCaptchaPreservesNativeInputDeliveryAndCleanup(t *testing.T) {
	const token = " synthetic-signin-provider-response \t"
	encoded, err := json.Marshal(token)
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"fresh", "denied", "native error", "cancelled"} {
		t.Run(mode, func(t *testing.T) {
			f, c, work, request := newSigninCaptcha(t)
			want := http.StatusOK
			if mode == "denied" {
				want = http.StatusForbidden
			} else {
				signinIssuance(t, f, c, work.signinWork)
			}
			if mode == "native error" {
				work.err = errors.New(token)
				want = http.StatusServiceUnavailable
			}
			if mode == "cancelled" {
				ctx, cancel := context.WithCancel(request.Context())
				defer cancel()
				request, work.cancel = request.WithContext(ctx), cancel
				want = http.StatusServiceUnavailable
			}
			handler, _ := signinCaptchaDocument(t, c, true)
			if work.reads != 0 || work.calls != 0 || f.rate.calls != 0 {
				t.Fatal("selected construction performed native IO")
			}
			request.Body = signupBody(request, signinCaptchaBody(`,"captchaToken":`+string(encoded)))
			out := httptest.NewRecorder()
			handler.ServeHTTP(out, request)
			if out.Code != want || work.captchaCalls != 1 || work.ordinaryCalls != 0 || work.calls != 1 || work.reads != 1 || f.rate.calls != 2 {
				t.Fatalf("selected signin dispatch: status %d, want %d", out.Code, want)
			}
			if work.token != token || work.rawPassword != " synthetic-password " || work.last.Identifier != "person@EXAMPLE.test" || work.last.TenantID != "tenant-a" || work.last.PreAuthID != "AQEBAQEBAQEBAQEBAQEBAQ" || work.last.Cookie.Token() != f.wire || work.last.Device == "" || work.last.Origin != string(c.Origin) || work.last.Caller.Request.Action != "identity.password.signin" {
				t.Fatal("selected signin changed original password, flow, owner or browser input")
			}
			if work.last.Password.Len() != 0 || len(work.borrowed) != len(token) || !bytes.Equal(work.borrowed, make([]byte, len(token))) {
				t.Fatal("selected signin retained password or borrowed provider bytes")
			}
			if strings.Contains(out.Body.String(), "captchaToken") || strings.Contains(out.Body.String(), "synthetic-signin-provider-response") || strings.Contains(out.Body.String(), "synthetic-password") || strings.Contains(out.Header().Get("Set-Cookie"), "synthetic-signin-provider-response") {
				t.Fatal("selected signin disclosed sensitive input")
			}
			cookies := out.Result().Cookies()
			if mode == "fresh" {
				if len(cookies) != 1 || cookies[0].Name != "__Host-identity_session" || !cookies[0].Secure || !cookies[0].HttpOnly || out.Header().Get("X-CSRF-Token") == "" {
					t.Fatal("CAPTCHA selection lost the original fresh session delivery")
				}
				if _, err := session.ParseToken(cookies[0].Value); err != nil {
					t.Fatal("selected signin delivered an invalid session bearer")
				}
			} else if len(cookies) != 0 || out.Header().Get("X-CSRF-Token") != "" {
				t.Fatal("selected signin failure delivered credentials")
			}
		})
	}
}

func TestSigninCaptchaClosedInputAndByteBounds(t *testing.T) {
	for _, tc := range []struct {
		name, field string
		accepted    bool
	}{
		{"missing", "", false},
		{"null", `,"captchaToken":null`, false},
		{"empty", `,"captchaToken":""`, false},
		{"not a string", `,"captchaToken":true`, false},
		{"duplicate", `,"captchaToken":"a","captchaToken":"b"`, false},
		{"unknown field", `,"captchaToken":"a","recipient":"foreign"`, false},
		{"one byte", `,"captchaToken":"a"`, true},
		{"remember", `,"captchaToken":"a","remember":false`, true},
		{"8192 UTF-8 bytes", `,"captchaToken":"` + strings.Repeat("é", 4096) + `"`, true},
		{"over 8192 UTF-8 bytes", `,"captchaToken":"` + strings.Repeat("é", 4097) + `"`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, c, work, request := newSigninCaptcha(t)
			handler, _ := signinCaptchaDocument(t, c, true)
			request.Body = signupBody(request, signinCaptchaBody(tc.field))
			out := httptest.NewRecorder()
			handler.ServeHTTP(out, request)
			want := http.StatusBadRequest
			if tc.accepted {
				want = http.StatusForbidden
			}
			if out.Code != want || work.ordinaryCalls != 0 {
				t.Fatalf("selected signin input: status %d, want %d", out.Code, want)
			}
			if !tc.accepted && (work.captchaCalls != 0 || work.reads != 0 || f.rate.calls != 0) {
				t.Fatal("invalid CAPTCHA input entered admission or native work")
			}
			if tc.accepted && (work.captchaCalls != 1 || work.reads != 1 || f.rate.calls != 2) {
				t.Fatal("bounded provider input missed the selected native port")
			}
		})
	}
}

func TestSigninCaptchaRetainsOriginalBrowserAdmission(t *testing.T) {
	for _, denied := range []string{"origin", "wrong origin", "flow", "device", "authorization", "retry key", "callback"} {
		t.Run(denied, func(t *testing.T) {
			f, c, work, request := newSigninCaptcha(t)
			handler, _ := signinCaptchaDocument(t, c, true)
			body := signinCaptchaBody(`,"captchaToken":"synthetic-signin-provider-response"`)
			want := http.StatusBadRequest
			switch denied {
			case "origin":
				request.Header.Del("Origin")
				want = http.StatusForbidden
			case "wrong origin":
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
			case "authorization":
				request.Header.Set("Authorization", "Bearer synthetic")
			case "retry key":
				request.Header.Set("Idempotency-Key", "synthetic")
			case "callback":
				body = strings.Replace(body, `"callbackURL":""`, `"callbackURL":"https://foreign.example"`, 1)
			}
			request.Body = signupBody(request, body)
			out := httptest.NewRecorder()
			handler.ServeHTTP(out, request)
			if out.Code != want || work.captchaCalls != 0 || work.ordinaryCalls != 0 || work.reads != 0 || f.rate.calls != 0 {
				t.Fatal("CAPTCHA selection bypassed original browser admission")
			}
		})
	}
}

func TestSigninCaptchaRequiresTheConfiguredNativeOwner(t *testing.T) {
	_, c, _, _ := newSignin(t)
	var absent *signinCaptchaWork
	typedNil := c
	typedNil.Service = absent
	for _, config := range []passwordhttp.FeatureConfig{{}, {Signin: &c}, {Signin: &typedNil}} {
		feature, err := passwordhttp.NewFeatureWithSigninCaptcha(config)
		if !errors.Is(err, identityhttp.ErrInvalidInput) || feature.ID() != "" {
			t.Fatal("CAPTCHA signin accepted missing signin or an ordinary-only native owner")
		}
	}
}

func TestSigninCaptchaDoesNotSelectSiblingResetCaptcha(t *testing.T) {
	f, c, work, request := newSigninCaptcha(t)
	signinIssuance(t, f, c, work.signinWork)
	_, reset, resetWork, resetRequest := newResetRequestCaptcha(t)
	reset.Service = resetWork.resetRequestWork
	feature, err := passwordhttp.NewFeatureWithSigninCaptcha(passwordhttp.FeatureConfig{Signin: &c, ResetRequest: &reset})
	if err != nil {
		t.Fatal(err)
	}
	handler, doc, err := identityhttp.NewDocumentedHandler(context.Background(), identityhttp.DocumentConfig{Title: "Combined", Version: "1"}, identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
	if err != nil || len(doc.Operations()) != 2 {
		t.Fatal("combined CAPTCHA signin composition", err)
	}
	resetRequest.Body = signupBody(resetRequest, resetRequestCaptchaBody(""))
	resetOut := httptest.NewRecorder()
	handler.ServeHTTP(resetOut, resetRequest)
	if resetOut.Code != http.StatusOK || resetWork.calls != 1 || resetWork.captchaCalls != 0 {
		t.Fatal("selected signin changed ordinary sibling reset admission")
	}
	request.Body = signupBody(request, signinCaptchaBody(`,"captchaToken":"synthetic-signin-provider-response"`))
	out := httptest.NewRecorder()
	handler.ServeHTTP(out, request)
	if out.Code != http.StatusOK || work.captchaCalls != 1 || work.ordinaryCalls != 0 {
		t.Fatal("sibling reset changed selected signin admission")
	}
}

func TestSigninCaptchaWireAndLegacySelection(t *testing.T) {
	for _, selected := range []bool{false, true} {
		f, c, work, request := newSigninCaptcha(t)
		signinIssuance(t, f, c, work.signinWork)
		handler, document := signinCaptchaDocument(t, c, selected)
		var doc struct {
			Paths map[string]map[string]struct {
				OperationID string `json:"operationId"`
				RequestBody struct {
					Content map[string]struct {
						Schema struct {
							AdditionalProperties *bool
							Required             []string
							Properties           map[string]struct {
								Type      string
								WriteOnly bool
								MinLength int
								MaxLength int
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
		op := doc.Paths["/v1/password/signin"]["post"]
		schema := op.RequestBody.Content["application/json"].Schema
		field, present := schema.Properties["captchaToken"]
		if op.OperationID != "identity.password.signin" || schema.AdditionalProperties == nil || *schema.AdditionalProperties || present != selected || slices.Contains(schema.Required, "captchaToken") != selected {
			t.Fatal("CAPTCHA selection changed the route or closed request contract")
		}
		if selected && (field.Type != "string" || !field.WriteOnly || field.MinLength != 1 || field.MaxLength != 8192) {
			t.Fatal("selected signin omitted bounded write-only provider input")
		}
		if strings.Contains(string(op.Responses), "captchaToken") {
			t.Fatal("signin response advertises provider input")
		}
		fieldJSON := ""
		if selected {
			fieldJSON = `,"captchaToken":"synthetic-provider-response"`
		}
		request.Body = signupBody(request, signinCaptchaBody(fieldJSON))
		out := httptest.NewRecorder()
		handler.ServeHTTP(out, request)
		if out.Code != http.StatusOK || len(out.Result().Cookies()) != 1 || work.captchaCalls != map[bool]int{false: 0, true: 1}[selected] || work.ordinaryCalls != map[bool]int{false: 1, true: 0}[selected] {
			t.Fatal("selection changed legacy delivery or selected the wrong native method")
		}
	}
	f, c, work, request := newSigninCaptcha(t)
	handler, _ := signinCaptchaDocument(t, c, false)
	request.Body = signupBody(request, signinCaptchaBody(`,"captchaToken":"synthetic-unselected-token"`))
	out := httptest.NewRecorder()
	handler.ServeHTTP(out, request)
	if out.Code != http.StatusBadRequest || work.calls != 0 || work.reads != 0 || f.rate.calls != 0 {
		t.Fatal("ordinary signin accepted an unselected CAPTCHA field")
	}
}
