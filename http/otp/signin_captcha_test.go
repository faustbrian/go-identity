package otphttp_test

import (
	"context"
	"encoding/json"
	"errors"
	otphttp "github.com/faustbrian/go-identity/http/otp"
	"github.com/faustbrian/go-identity/otp"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

type captchaSigninOwner struct {
	*owner
	token string
}

func (s *captchaSigninOwner) SigninWithCaptcha(ctx context.Context, r otp.SigninRequest, token []byte) (otp.SigninResult, error) {
	s.token = string(token)
	return s.owner.Signin(ctx, r)
}

func TestSigninCaptchaHTTPRequiresTokenAndNeverFallsBack(t *testing.T) {
	c, native, body := fixture(t)
	selected := &captchaSigninOwner{owner: native}
	c.Captcha = selected
	handler, err := otphttp.NewSigninHandler(c)
	if err != nil {
		t.Fatal(err)
	}
	missing := httptest.NewRecorder()
	handler.ServeHTTP(missing, request(body))
	if missing.Code != 400 || native.attempts != 0 {
		t.Fatal("missing CAPTCHA reached native signin")
	}
	body = strings.TrimSuffix(body, "}") + `,"captchaToken":"synthetic-response"}`
	native.result = func(ctx context.Context, r otp.SigninRequest) (otp.SigninResult, error) {
		return issuance(t, c, r), nil
	}
	valid := httptest.NewRecorder()
	handler.ServeHTTP(valid, request(body))
	if valid.Code != 200 || native.attempts != 1 || selected.token != "synthetic-response" {
		t.Fatal("selected CAPTCHA not consumed once", valid.Code)
	}
	native.result = func(context.Context, otp.SigninRequest) (otp.SigninResult, error) {
		return otp.SigninResult{}, errors.New("synthetic denial")
	}
	denied := httptest.NewRecorder()
	handler.ServeHTTP(denied, request(body))
	if denied.Code != http.StatusServiceUnavailable || native.attempts != 2 || len(denied.Result().Cookies()) != 0 || denied.Header().Get("X-CSRF-Token") != "" {
		t.Fatal("CAPTCHA denial fell back or disclosed credentials")
	}
	feature, err := otphttp.NewSigninFeature(c)
	if err != nil {
		t.Fatal(err)
	}
	var wire struct {
		RequestBody struct {
			Content map[string]struct {
				Schema struct {
					Required   []string
					Properties map[string]struct{ WriteOnly bool }
				}
			}
		}
	}
	if err := json.Unmarshal(feature.Operations()[0].Wire.Definition, &wire); err != nil {
		t.Fatal(err)
	}
	schema := wire.RequestBody.Content["application/json"].Schema
	if len(schema.Required) != 4 || !schema.Properties["captchaToken"].WriteOnly {
		t.Fatal("selected token wire lost its required secret contract")
	}
}
