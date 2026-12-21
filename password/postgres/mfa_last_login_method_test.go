package passwordpostgres

import (
	"errors"
	"testing"
	"time"

	"github.com/faustbrian/go-identity/password"
	"github.com/faustbrian/go-identity/session"
)

func TestMFASigninLastLoginMethodRejectsUnselectedAndForeignProfiles(t *testing.T) {
	for _, method := range []session.LoginMethodID{"", "totp", "password"} {
		var policy session.LastLoginMethodPolicy
		if method != "" {
			var err error
			policy, err = session.NewLastLoginMethodPolicy(session.LastLoginMethodPolicyConfig{
				Namespace: "application", NoticeVersion: "explicit-v1", Methods: []session.LoginMethodID{method}, Retention: time.Hour,
			})
			if err != nil {
				t.Fatal(err)
			}
		}
		if service, err := NewMFASigninServiceWithLastLoginMethod(nil, SigninConfig{}, MFAChallengeConfig{}, policy); service != nil || !errors.Is(err, password.ErrPasswordWork) {
			t.Fatal("selected tracking bypassed original signin/MFA configuration", err)
		}
	}
}
