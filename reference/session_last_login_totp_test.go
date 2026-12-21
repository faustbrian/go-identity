package reference

import (
	"testing"
	"time"

	"github.com/faustbrian/go-identity/password"
	passwordpg "github.com/faustbrian/go-identity/password/postgres"
	"github.com/faustbrian/go-identity/phone"
	"github.com/faustbrian/go-identity/session"
	"github.com/faustbrian/go-identity/username"
)

func TestPasswordTOTPDurableLastLoginRequiresBothOriginalWriters(t *testing.T) {
	policy := func(methods ...session.LoginMethodID) *session.LastLoginMethodPolicy {
		t.Helper()
		p, err := session.NewLastLoginMethodPolicy(session.LastLoginMethodPolicyConfig{
			Namespace: "application", NoticeVersion: "explicit-v1", Methods: methods, Retention: time.Hour,
		})
		if err != nil {
			t.Fatal(err)
		}
		return &p
	}
	for _, variant := range []string{"selected", "explicit totp", "off", "history missing", "password only", "totp only", "MFA missing", "TOTP missing", "OTP mixed", "recovery", "phone", "username", "bearer", "trusted issuance", "trusted use"} {
		t.Run(variant, func(t *testing.T) {
			c := StoreConfiguration{
				Session:        &SessionConfiguration{LastLoginMethodHistory: true, LastLoginMethod: policy("password", "totp")},
				PasswordSignin: &PasswordSigninConfiguration{MFA: &passwordpg.MFAChallengeConfig{}, TOTP: &PasswordTOTPConfiguration{}},
			}
			switch variant {
			case "explicit totp":
				c.PasswordSignin.MFA.AllowedMethods = []string{"totp"}
			case "off":
				c.Session.LastLoginMethod = nil
			case "history missing":
				c.Session.LastLoginMethodHistory = false
			case "password only":
				c.Session.LastLoginMethod = policy("password")
			case "totp only":
				c.Session.LastLoginMethod = policy("totp")
			case "MFA missing":
				c.PasswordSignin.MFA = nil
			case "TOTP missing":
				c.PasswordSignin.TOTP = nil
			case "OTP mixed":
				c.PasswordSignin.MFA.AllowedMethods = []string{"totp", "otp"}
			case "recovery":
				c.PasswordSignin.Recovery = &PasswordRecoveryConfiguration{}
			case "phone":
				c.PasswordSignin.Native.Phone = new(phone.NumberPolicy)
			case "username":
				c.PasswordSignin.Native.Username = new(username.Policy)
			case "bearer":
				c.PasswordSignin.Native.Transport = password.BearerSignin
			case "trusted issuance":
				c.PasswordSignin.TrustedDevice = &PasswordTOTPTrustedDeviceConfiguration{}
			case "trusted use":
				c.PasswordSignin.TrustedDeviceUse = &PasswordTrustedDeviceUseConfiguration{}
			}
			want := variant == "selected" || variant == "explicit totp"
			if got := passwordTOTPLastLoginSelected(c); got != want {
				t.Fatalf("durable original writer selection=%t wanted=%t", got, want)
			}
		})
	}
}
