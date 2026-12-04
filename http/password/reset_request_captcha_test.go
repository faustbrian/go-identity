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
)

type resetRequestCaptchaWork struct {
	*resetRequestWork
	captchaCalls, ordinaryCalls int
	token                       string
	borrowed                    []byte
	err                         error
}

var _ password.CaptchaResetRequester = (*resetRequestCaptchaWork)(nil)

func (s *resetRequestCaptchaWork) ResetRequest(context.Context, password.ResetRequestRequest) (password.ResetRequestResult, error) {
	s.ordinaryCalls++
	return password.ResetRequestResult{}, password.ErrPasswordWork
}

func (s *resetRequestCaptchaWork) ResetRequestWithCaptcha(ctx context.Context, r password.CaptchaResetRequest) (password.ResetRequestResult, error) {
	s.captchaCalls++
	s.token = string(r.CaptchaToken)
	s.borrowed = r.CaptchaToken
	if r.Validate() != nil {
		panic("invalid selected reset request entered native work")
	}
	result, err := s.resetRequestWork.ResetRequest(ctx, r.Request)
	if s.err != nil {
		return password.ResetRequestResult{}, s.err
	}
	return result, err
}

func newResetRequestCaptcha(t *testing.T) (*changeFixture, passwordhttp.ResetRequestConfig, *resetRequestCaptchaWork, *http.Request) {
	t.Helper()
	f, signup, _, device := newSignup(t)
	work := &resetRequestCaptchaWork{resetRequestWork: &resetRequestWork{base: f}}
	c := passwordhttp.ResetRequestConfig{Network: signup.Network, Service: work, Rate: signup.Rate, Origin: signup.Origin, CallbackURL: "https://identity.test/reset", Device: signup.Device, ActorID: signup.ActorID, PolicyRevision: signup.PolicyRevision, Now: signup.Now, MaximumDuration: signup.MaximumDuration}
	c.Network.Limits.MaximumBodyBytes = 16 << 10
	c.Network.Limits.MaximumDecodedBytes = 16 << 10
	r := signupRequest(f, device)
	r.URL.Path, r.RequestURI = "/v1/password/reset-request", "/v1/password/reset-request"
	return f, c, work, r
}

func resetRequestCaptchaBody(field string) string {
	return `{"commandID":"AQEBAQEBAQEBAQEBAQEBAQ","identifier":"person@EXAMPLE.test","callbackURL":"https://identity.test/reset"` + field + `}`
}

func resetRequestCaptchaDocument(t *testing.T, c passwordhttp.ResetRequestConfig, selected bool) (http.Handler, identityhttp.OpenAPIDocument) {
	t.Helper()
	config := passwordhttp.FeatureConfig{ResetRequest: &c}
	var feature identityhttp.Feature
	var err error
	if selected {
		feature, err = passwordhttp.NewFeatureWithResetRequestCaptcha(config)
	} else {
		feature, err = passwordhttp.NewFeature(config)
	}
	if err != nil || feature.ID() != "identity/password" {
		t.Fatal("reset CAPTCHA feature construction", err)
	}
	h, document, err := identityhttp.NewDocumentedHandler(context.Background(), identityhttp.DocumentConfig{Title: "Reset CAPTCHA", Version: "1"}, identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
	if err != nil || len(document.Operations()) != 1 {
		t.Fatal("reset CAPTCHA selected composition", err)
	}
	return h, document
}

func TestResetRequestCaptchaDispatchPreservesInputAndNeverFallsBack(t *testing.T) {
	const token = " synthetic-reset-provider-response \t"
	encoded, err := json.Marshal(token)
	if err != nil {
		t.Fatal(err)
	}
	for _, unavailable := range []bool{false, true} {
		t.Run(map[bool]string{false: "accepted", true: "native unavailable"}[unavailable], func(t *testing.T) {
			f, c, work, request := newResetRequestCaptcha(t)
			if unavailable {
				work.err = password.ErrPasswordWork
			}
			handler, _ := resetRequestCaptchaDocument(t, c, true)
			request.Body = signupBody(request, resetRequestCaptchaBody(`,"captchaToken":`+string(encoded)))
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			want := http.StatusOK
			if unavailable {
				want = http.StatusServiceUnavailable
			}
			if response.Code != want || work.captchaCalls != 1 || work.ordinaryCalls != 0 || work.reads != 1 || f.rate.calls != 2 {
				t.Fatalf("selected reset dispatch: status %d, want %d", response.Code, want)
			}
			if work.token != token || work.last.Identifier != "person@EXAMPLE.test" || work.last.CommandID != "AQEBAQEBAQEBAQEBAQEBAQ" || work.last.Device == "" || work.last.Origin != string(c.Origin) {
				t.Fatal("selected reset changed original input or browser correlation")
			}
			if len(work.borrowed) != len(token) || !bytes.Equal(work.borrowed, make([]byte, len(token))) {
				t.Fatal("selected reset retained borrowed CAPTCHA bytes after return")
			}
			key, err := identity.NewIdempotencyKey([]byte(request.Header.Get("Idempotency-Key")))
			if err != nil {
				t.Fatal(err)
			}
			wantKey, err := key.Digest([32]byte{7})
			if err != nil {
				t.Fatal(err)
			}
			gotKey, err := work.last.IdempotencyKey.Digest([32]byte{7})
			if err != nil || gotKey != wantKey {
				t.Fatal("selected reset changed the original retry key")
			}
			if strings.Contains(response.Body.String(), "synthetic-reset-provider-response") || strings.Contains(response.Body.String(), "captchaToken") || len(response.Result().Cookies()) != 0 {
				t.Fatal("reset acknowledgement disclosed CAPTCHA or issued credentials")
			}
			var out passwordhttp.ResetRequestResponse
			if json.Unmarshal(response.Body.Bytes(), &out) != nil || out.Accepted == unavailable {
				t.Fatal("selected reset acknowledgement contradicted the native outcome")
			}
			if !unavailable && (out.CommitOutcome != "committed" || out.CommandID != "AgICAgICAgICAgICAgICAg" || out.Recovery == nil || out.Recovery.AttemptID != work.last.CommandID) {
				t.Fatal("selected reset lost original recovery correlation")
			}
		})
	}
}

func TestResetRequestCaptchaClosedInputAndByteBounds(t *testing.T) {
	for _, tc := range []struct {
		name, field string
		want        int
	}{
		{"missing", "", http.StatusBadRequest},
		{"empty", `,"captchaToken":""`, http.StatusBadRequest},
		{"null", `,"captchaToken":null`, http.StatusBadRequest},
		{"not a string", `,"captchaToken":true`, http.StatusBadRequest},
		{"duplicate", `,"captchaToken":"one","captchaToken":"two"`, http.StatusBadRequest},
		{"unknown field", `,"captchaToken":"one","recipient":"foreign"`, http.StatusBadRequest},
		{"one byte", `,"captchaToken":"a"`, http.StatusOK},
		{"8192 UTF-8 bytes", `,"captchaToken":"` + strings.Repeat("é", 4096) + `"`, http.StatusOK},
		{"over 8192 UTF-8 bytes", `,"captchaToken":"` + strings.Repeat("é", 4097) + `"`, http.StatusBadRequest},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, c, work, request := newResetRequestCaptcha(t)
			handler, _ := resetRequestCaptchaDocument(t, c, true)
			request.Body = signupBody(request, resetRequestCaptchaBody(tc.field))
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			if response.Code != tc.want || work.ordinaryCalls != 0 {
				t.Fatalf("selected reset input: status %d, want %d", response.Code, tc.want)
			}
			if tc.want != http.StatusOK {
				if work.captchaCalls != 0 || work.reads != 0 || f.rate.calls != 0 {
					t.Fatal("invalid CAPTCHA input entered rate or native work")
				}
				return
			}
			if work.captchaCalls != 1 || work.reads != 1 || f.rate.calls != 2 {
				t.Fatal("bounded CAPTCHA input did not reach the selected native port")
			}
		})
	}
}

func TestResetRequestCaptchaPreservesBrowserAdmission(t *testing.T) {
	for _, missing := range []string{"Origin", "Cookie", "Idempotency-Key"} {
		t.Run(missing, func(t *testing.T) {
			f, c, work, request := newResetRequestCaptcha(t)
			handler, _ := resetRequestCaptchaDocument(t, c, true)
			request.Header.Del(missing)
			request.Body = signupBody(request, resetRequestCaptchaBody(`,"captchaToken":"synthetic-reset-captcha"`))
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			want := http.StatusBadRequest
			if missing == "Origin" {
				want = http.StatusForbidden
			}
			if response.Code != want || work.captchaCalls != 0 || work.ordinaryCalls != 0 || work.reads != 0 || f.rate.calls != 0 {
				t.Fatal("selected CAPTCHA reset bypassed existing browser admission")
			}
		})
	}
}

func TestResetRequestCaptchaRequiresTheConfiguredNativePort(t *testing.T) {
	_, c, work, _ := newResetRequestCaptcha(t)
	c.Service = work.resetRequestWork
	for _, config := range []passwordhttp.FeatureConfig{{}, {ResetRequest: &c}} {
		feature, err := passwordhttp.NewFeatureWithResetRequestCaptcha(config)
		if !errors.Is(err, identityhttp.ErrInvalidInput) || feature.ID() != "" {
			t.Fatal("selected reset CAPTCHA accepted missing initiation or an ordinary-only service")
		}
	}
}

func TestResetRequestCaptchaWireAndLegacySelection(t *testing.T) {
	for _, selected := range []bool{false, true} {
		t.Run(map[bool]string{false: "ordinary", true: "CAPTCHA"}[selected], func(t *testing.T) {
			f, c, work, request := newResetRequestCaptcha(t)
			handler, document := resetRequestCaptchaDocument(t, c, selected)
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
			if err := json.Unmarshal(document.JSON(), &doc); err != nil {
				t.Fatal(err)
			}
			operation := doc.Paths["/v1/password/reset-request"]["post"]
			schema := operation.RequestBody.Content["application/json"].Schema
			field, present := schema.Properties["captchaToken"]
			if operation.OperationID != "identity.password.reset-request" || schema.AdditionalProperties == nil || *schema.AdditionalProperties || present != selected || slices.Contains(schema.Required, "captchaToken") != selected {
				t.Fatal("reset CAPTCHA selection changed the route or closed request contract")
			}
			for _, name := range []string{"commandID", "identifier", "callbackURL"} {
				if !slices.Contains(schema.Required, name) {
					t.Fatal("reset CAPTCHA schema lost a required original input")
				}
			}
			if selected && (field.Type != "string" || !field.WriteOnly || field.MinLength != 1 || field.MaxLength != 8192) {
				t.Fatal("selected reset CAPTCHA schema omitted the bounded write-only token")
			}
			if strings.Contains(string(operation.Responses), "captchaToken") {
				t.Fatal("reset CAPTCHA appeared in a response schema")
			}
			request.Body = signupBody(request, resetRequestCaptchaBody(`,"captchaToken":"synthetic-reset-captcha"`))
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			if !selected && (response.Code != http.StatusBadRequest || work.captchaCalls != 0 || work.ordinaryCalls != 0 || work.reads != 0 || f.rate.calls != 0) {
				t.Fatal("ordinary reset accepted an unselected CAPTCHA field")
			}
			if selected && (response.Code != http.StatusOK || work.captchaCalls != 1 || work.ordinaryCalls != 0) {
				t.Fatal("documented CAPTCHA reset did not dispatch to its selected port")
			}
		})
	}
}
