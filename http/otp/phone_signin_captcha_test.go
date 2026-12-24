package otphttp_test

import (
	"context"
	"net/http/httptest"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
	otphttp "github.com/faustbrian/go-identity/http/otp"
	"github.com/faustbrian/go-identity/otp"
)

type phoneCaptchaSigninOwner struct {
	*phoneSigninOwner
	token string
	plain int
}

func (o *phoneCaptchaSigninOwner) Signin(context.Context, otp.SigninRequest) (otp.SigninResult, error) {
	o.plain++
	return otp.SigninResult{}, identity.ForbiddenError{}
}

func (o *phoneCaptchaSigninOwner) SigninWithCaptcha(ctx context.Context, r otp.SigninRequest, token []byte) (otp.SigninResult, error) {
	o.token = string(token)
	return o.phoneSigninOwner.Signin(ctx, r)
}

// The SMS-code signin accepts CAPTCHA only from its own phone owner: the token
// is required, reaches the selected entry once and never falls back to plain
// signin, and a foreign CAPTCHA owner refuses composition.
func TestPhoneSigninCaptchaRequiresTokenFromTheSamePhoneOwner(t *testing.T) {
	c, native, body := fixture(t)
	owner := &phoneCaptchaSigninOwner{phoneSigninOwner: &phoneSigninOwner{t: t, config: c, channel: otp.ChannelSMS, kind: identity.IdentifierPhone}}
	c.Service, c.Source, c.Captcha = owner, owner, owner
	h, err := otphttp.NewPhoneSigninHandler(c)
	if err != nil {
		t.Fatal(err)
	}
	missing := httptest.NewRecorder()
	h.ServeHTTP(missing, phoneFinishRequest(body))
	if missing.Code != 400 || owner.attempts != 0 || owner.plain != 0 {
		t.Fatal("missing CAPTCHA reached phone signin", missing.Code)
	}
	withToken := strings.TrimSuffix(body, "}") + `,"captchaToken":"synthetic-response"}`
	w := httptest.NewRecorder()
	h.ServeHTTP(w, phoneFinishRequest(withToken))
	if w.Code != 200 || owner.attempts != 1 || owner.plain != 0 || owner.token != "synthetic-response" || len(w.Result().Cookies()) != 1 {
		t.Fatal("selected phone CAPTCHA not consumed once through its own entry", w.Code)
	}
	foreign := &captchaSigninOwner{owner: native} // an email OTP CAPTCHA owner
	c.Captcha = foreign
	if _, err := otphttp.NewPhoneSigninHandler(c); err == nil {
		t.Fatal("phone signin accepted a CAPTCHA owner other than its phone owner")
	}
	// A non-comparable owner value is refused, never compared with a panic.
	uncomparable := uncomparablePhoneOwner{phoneCaptchaSigninOwner: owner, extra: []string{"x"}}
	c.Service, c.Source, c.Captcha = uncomparable, uncomparable, uncomparable
	if _, err := otphttp.NewPhoneSigninHandler(c); err == nil {
		t.Fatal("phone signin accepted a non-comparable CAPTCHA owner")
	}
}

type uncomparablePhoneOwner struct {
	*phoneCaptchaSigninOwner
	extra []string
}
