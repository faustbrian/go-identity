package postgres

import (
	"context"
	"github.com/faustbrian/go-identity/otp"
	"testing"
)

func TestSigninCaptchaRejectsUnselectedAndMissingToken(t *testing.T) {
	for _, service := range []*SigninService{nil, {}, {sender: &SendService{}}} {
		if result, err := service.SigninWithCaptcha(context.Background(), otp.SigninRequest{}, []byte("synthetic")); err == nil || result.SessionID != "" {
			t.Fatal("unselected CAPTCHA signin admitted")
		}
	}
	if s, err := NewSigninServiceWithCaptcha(nil, SigninConfig{}, SigninCaptchaConfig{}); s != nil || err == nil {
		t.Fatal("empty CAPTCHA composition admitted")
	}
}
