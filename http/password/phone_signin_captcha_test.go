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
	"github.com/faustbrian/go-identity/password"
	"github.com/faustbrian/go-identity/session"
)

func newPhoneSigninCaptcha(t *testing.T) (*changeFixture, passwordhttp.SigninConfig, *signinCaptchaWork, *http.Request) {
	t.Helper()
	f, c, work, request := newSigninCaptcha(t)
	query, flow, err := work.result.Recovery.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	query.OperationID = "identity.phone.password-signin"
	work.result.Recovery, err = password.NewSigninRecovery(query, flow)
	if err != nil {
		t.Fatal(err)
	}
	work.canonical = "+12025550123"
	request.URL.Path, request.RequestURI = "/v1/phone/password-signin", "/v1/phone/password-signin"
	return f, c, work, request
}

func phoneSigninCaptchaBody(field string) string {
	return `{"flowID":"AQEBAQEBAQEBAQEBAQEBAQ","phoneNumber":"+12025550123","password":" synthetic-password ","callbackURL":""` + field + `}`
}

func phoneSigninCaptchaDocument(t *testing.T, c passwordhttp.SigninConfig, selected bool) (http.Handler, []byte) {
	t.Helper()
	var feature identityhttp.Feature
	var err error
	if selected {
		feature, err = passwordhttp.NewPhoneSigninFeatureWithCaptcha(c)
	} else {
		feature, err = passwordhttp.NewPhoneSigninFeature(c)
	}
	if err != nil || feature.ID() != "identity/phone" {
		t.Fatal("phone signin CAPTCHA feature construction", err)
	}
	handler, document, err := identityhttp.NewDocumentedHandler(t.Context(), identityhttp.DocumentConfig{Title: "Phone signin CAPTCHA", Version: "1"}, identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
	if err != nil || len(document.Operations()) != 1 {
		t.Fatal("phone signin CAPTCHA composition", err)
	}
	return handler, document.JSON()
}

func TestPhoneSigninCaptchaOriginalInputAndFreshOnlyDelivery(t *testing.T) {
	const token = " synthetic-phone-provider-response \t"
	encoded, err := json.Marshal(token)
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"fresh", "denied", "native error", "cancelled", "replayed", "unknown"} {
		t.Run(mode, func(t *testing.T) {
			f, c, work, request := newPhoneSigninCaptcha(t)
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
			handler, _ := phoneSigninCaptchaDocument(t, c, true)
			if work.reads != 0 || work.calls != 0 || f.rate.calls != 0 {
				t.Fatal("phone CAPTCHA construction performed native IO")
			}
			request.Body = signupBody(request, phoneSigninCaptchaBody(`,"captchaToken":`+string(encoded)))
			out := httptest.NewRecorder()
			handler.ServeHTTP(out, request)
			if out.Code != want || work.captchaCalls != 1 || work.ordinaryCalls != 0 || work.calls != 1 || work.reads != 1 || f.rate.calls != 2 {
				t.Fatalf("phone CAPTCHA dispatch: status %d, want %d", out.Code, want)
			}
			if work.token != token || work.rawPassword != " synthetic-password " || work.last.Identifier != "+12025550123" || work.last.TenantID != "tenant-a" || work.last.PreAuthID != "AQEBAQEBAQEBAQEBAQEBAQ" || work.last.Cookie.Token() != f.wire || work.last.Device == "" || work.last.Origin != string(c.Origin) || work.last.Caller.Request.Action != "identity.phone.password-signin" || work.last.Caller.Request.Resource.ID != "identity.phone.password-signin" || work.last.Remember.Choice() != session.BrowserSession {
				t.Fatal("phone CAPTCHA changed original input, action or browser custody")
			}
			if work.last.Password.Len() != 0 || len(work.borrowed) != len(token) || !bytes.Equal(work.borrowed, make([]byte, len(token))) {
				t.Fatal("phone CAPTCHA retained password or borrowed provider bytes")
			}
			if strings.Contains(out.Body.String(), "captchaToken") || strings.Contains(out.Body.String(), "synthetic-phone-provider-response") || strings.Contains(out.Body.String(), "synthetic-password") || strings.Contains(out.Body.String(), "+12025550123") {
				t.Fatal("phone CAPTCHA disclosed sensitive input")
			}
			cookies := out.Result().Cookies()
			if mode == "fresh" {
				if len(cookies) != 1 || cookies[0].Name != "__Host-identity_session" || !cookies[0].Secure || !cookies[0].HttpOnly || cookies[0].SameSite != http.SameSiteLaxMode || cookies[0].Path != "/" || cookies[0].Domain != "" || cookies[0].MaxAge != 0 || !cookies[0].Expires.IsZero() {
					t.Fatal("phone CAPTCHA changed original session cookie policy")
				}
				if _, err := session.ParseToken(cookies[0].Value); err != nil {
					t.Fatal("phone CAPTCHA delivered invalid session custody")
				}
				if _, err := session.ParseCSRFToken(out.Header().Get("X-CSRF-Token")); err != nil {
					t.Fatal("phone CAPTCHA omitted original synchronizer")
				}
			} else if len(cookies) != 0 || out.Header().Get("X-CSRF-Token") != "" {
				t.Fatal("phone CAPTCHA failure delivered credentials")
			}
			if out.Header().Get("X-MFA-Token") != "" {
				t.Fatal("phone CAPTCHA enabled an MFA continuation")
			}
		})
	}
}

func TestPhoneSigninCaptchaClosedInputAndByteBounds(t *testing.T) {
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
		{"email alternative", `,"captchaToken":"a","identifier":"person@example.test"`, false},
		{"username alternative", `,"captchaToken":"a","username":"person"`, false},
		{"OTP alternative", `,"captchaToken":"a","code":"123456"`, false},
		{"one byte", `,"captchaToken":"a"`, true},
		{"remember", `,"captchaToken":"a","remember":false`, true},
		{"8192 UTF-8 bytes", `,"captchaToken":"` + strings.Repeat("é", 4096) + `"`, true},
		{"over 8192 UTF-8 bytes", `,"captchaToken":"` + strings.Repeat("é", 4097) + `"`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, c, work, request := newPhoneSigninCaptcha(t)
			handler, _ := phoneSigninCaptchaDocument(t, c, true)
			request.Body = signupBody(request, phoneSigninCaptchaBody(tc.field))
			out := httptest.NewRecorder()
			handler.ServeHTTP(out, request)
			want := http.StatusBadRequest
			if tc.accepted {
				want = http.StatusForbidden
			}
			if out.Code != want || work.ordinaryCalls != 0 {
				t.Fatalf("phone CAPTCHA input: status %d, want %d", out.Code, want)
			}
			if !tc.accepted && (work.captchaCalls != 0 || work.reads != 0 || f.rate.calls != 0) {
				t.Fatal("invalid phone CAPTCHA input entered admission or native work")
			}
			if tc.accepted && (work.captchaCalls != 1 || work.reads != 1 || f.rate.calls != 2 || work.last.Remember.Choice() != session.BrowserSession) {
				t.Fatal("bounded phone CAPTCHA missed native dispatch or changed remember policy")
			}
		})
	}
}

func TestPhoneSigninCaptchaRetainsBrowserAndRateAdmission(t *testing.T) {
	for _, denied := range []string{"origin", "wrong origin", "flow", "device", "authorization", "retry key", "callback", "rate outage", "original target"} {
		t.Run(denied, func(t *testing.T) {
			f, c, work, request := newPhoneSigninCaptcha(t)
			handler, _ := phoneSigninCaptchaDocument(t, c, true)
			body := phoneSigninCaptchaBody(`,"captchaToken":"synthetic-phone-provider-response"`)
			want, wantSource, wantRate := http.StatusBadRequest, 0, 0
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
			case "rate outage":
				f.rate.fail = true
				want, wantRate = http.StatusServiceUnavailable, 1
			case "original target":
				work.sourceErr = identity.ForbiddenError{}
				want, wantSource, wantRate = http.StatusForbidden, 1, 1
			}
			request.Body = signupBody(request, body)
			out := httptest.NewRecorder()
			handler.ServeHTTP(out, request)
			if out.Code != want || work.captchaCalls != 0 || work.ordinaryCalls != 0 || work.reads != wantSource || f.rate.calls != wantRate {
				t.Fatalf("phone CAPTCHA browser or admission boundary: status %d, want %d", out.Code, want)
			}
			if len(out.Result().Cookies()) != 0 || out.Header().Get("X-CSRF-Token") != "" {
				t.Fatal("phone CAPTCHA admission failure delivered credentials")
			}
		})
	}
}

func TestPhoneSigninCaptchaRequiresSameNativeOwnerAndAdmitsMFA(t *testing.T) {
	_, c, work, _ := newPhoneSigninCaptcha(t)
	ordinary := c
	ordinary.Service = work.signinWork
	var absent *signinCaptchaWork
	typedNil := c
	typedNil.Service = absent
	mfa := c
	mfa.MFAContinuation = true
	for _, config := range []passwordhttp.SigninConfig{{}, ordinary, typedNil} {
		feature, err := passwordhttp.NewPhoneSigninFeatureWithCaptcha(config)
		if !errors.Is(err, identityhttp.ErrInvalidInput) || feature.ID() != "" {
			t.Fatal("phone CAPTCHA accepted an absent or ordinary-only owner")
		}
	}
	// A CAPTCHA-verified phone attempt for an enrolled account continues to MFA.
	if feature, err := passwordhttp.NewPhoneSigninFeatureWithCaptcha(mfa); err != nil || feature.ID() == "" {
		t.Fatal("phone CAPTCHA refused its MFA continuation", err)
	}
}

func TestPhoneSigninCaptchaWireAndExplicitSelection(t *testing.T) {
	for _, selected := range []bool{false, true} {
		t.Run(map[bool]string{false: "ordinary", true: "CAPTCHA"}[selected], func(t *testing.T) {
			f, c, work, request := newPhoneSigninCaptcha(t)
			signinIssuance(t, f, c, work.signinWork)
			handler, document := phoneSigninCaptchaDocument(t, c, selected)
			var doc struct {
				Paths map[string]map[string]struct {
					OperationID string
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
			op := doc.Paths["/v1/phone/password-signin"]["post"]
			schema := op.RequestBody.Content["application/json"].Schema
			field, present := schema.Properties["captchaToken"]
			if len(doc.Paths) != 1 || op.OperationID != "identity.phone.password-signin" || schema.AdditionalProperties == nil || *schema.AdditionalProperties || present != selected || slices.Contains(schema.Required, "captchaToken") != selected || !slices.Contains(schema.Required, "phoneNumber") {
				t.Fatal("phone CAPTCHA changed route, closed input or required selected fields")
			}
			if schema.Properties["identifier"].Type != "" || schema.Properties["username"].Type != "" || selected && (field.Type != "string" || !field.WriteOnly || field.MinLength != 1 || field.MaxLength != 8192) || strings.Contains(string(op.Responses), "captchaToken") {
				t.Fatal("phone CAPTCHA wire relabeled primary input or exposed provider response")
			}
			fieldJSON := ""
			if selected {
				fieldJSON = `,"captchaToken":"synthetic-phone-provider-response"`
			}
			request.Body = signupBody(request, phoneSigninCaptchaBody(fieldJSON))
			out := httptest.NewRecorder()
			handler.ServeHTTP(out, request)
			if out.Code != http.StatusOK || len(out.Result().Cookies()) != 1 || work.captchaCalls != map[bool]int{false: 0, true: 1}[selected] || work.ordinaryCalls != map[bool]int{false: 1, true: 0}[selected] {
				t.Fatal("phone CAPTCHA selection changed ordinary delivery or used fallback")
			}
		})
	}
	f, c, work, request := newPhoneSigninCaptcha(t)
	handler, _ := phoneSigninCaptchaDocument(t, c, false)
	request.Body = signupBody(request, phoneSigninCaptchaBody(`,"captchaToken":"synthetic-unselected-token"`))
	out := httptest.NewRecorder()
	handler.ServeHTTP(out, request)
	if out.Code != http.StatusBadRequest || work.calls != 0 || work.reads != 0 || f.rate.calls != 0 {
		t.Fatal("ordinary phone signin accepted unselected CAPTCHA input")
	}
}
