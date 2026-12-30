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
	for _, variant := range []string{"selected", "explicit totp", "off", "history missing", "password only", "totp only", "MFA missing", "TOTP missing", "OTP mixed", "OTP selected", "OTP not allowed", "security-key selected", "security-key missing", "recovery-code method", "recovery", "phone", "username", "bearer", "trusted issuance", "trusted use"} {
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
			case "OTP selected":
				c.PasswordSignin.MFA.AllowedMethods = []string{"totp", "otp"}
				c.PasswordSignin.OTP = &PasswordOTPConfiguration{}
				c.Session.LastLoginMethod = policy("password", "totp", "otp")
			case "OTP not allowed":
				c.PasswordSignin.MFA.AllowedMethods = []string{"totp", "otp"}
				c.PasswordSignin.OTP = &PasswordOTPConfiguration{}
			case "security-key selected":
				c.PasswordSignin.MFA.AllowedMethods = []string{"security-key"}
				c.PasswordSignin.TOTP = nil
				c.SecurityKeys = &SecurityKeyConfiguration{Assertion: &SecurityKeyAssertionConfiguration{}, Completion: &SecurityKeyCompletionConfiguration{}}
				c.Session.LastLoginMethod = policy("password", "security-key")
			case "security-key missing":
				c.PasswordSignin.MFA.AllowedMethods = []string{"security-key"}
				c.Session.LastLoginMethod = policy("password", "security-key")
			case "recovery-code method":
				c.PasswordSignin.MFA.AllowedMethods = []string{"totp", "recovery-code"}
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
			// A remembered device records its primary method through the device
			// completion, so issuance and use compose with durable history.
			want := variant == "selected" || variant == "explicit totp" || variant == "trusted issuance" || variant == "trusted use" ||
				variant == "OTP selected" || variant == "security-key selected"
			if got := passwordMFALastLoginSelected(c); got != want {
				t.Fatalf("durable original writer selection=%t wanted=%t", got, want)
			}
		})
	}
}

// A username or phone TOTP completion records "totp" without email MFA, as
// long as its owner records its own method; the preference owner then
// accepts password/TOTP sessions.
func TestIdentifierTOTPLastLoginRecordedWithoutEmailMFA(t *testing.T) {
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
	for _, variant := range []string{"username", "phone", "no identifier TOTP", "username unselected", "identifier method missing", "totp missing", "history missing"} {
		t.Run(variant, func(t *testing.T) {
			c := StoreConfiguration{
				Session:        &SessionConfiguration{LastLoginMethodHistory: true, LastLoginMethod: policy("password", UsernameLoginMethod, PhonePasswordLoginMethod, "totp")},
				PasswordSignin: &PasswordSigninConfiguration{},
			}
			switch variant {
			case "username":
				c.Username = &UsernameConfiguration{Signin: true, TOTP: &UsernameTOTPConfiguration{}}
			case "phone":
				c.PhoneSignin = &PhoneSigninConfiguration{TOTP: &PhoneTOTPConfiguration{}}
			case "username unselected":
				c.Username = &UsernameConfiguration{TOTP: &UsernameTOTPConfiguration{}}
			case "identifier method missing":
				c.Username = &UsernameConfiguration{Signin: true, TOTP: &UsernameTOTPConfiguration{}}
				c.Session.LastLoginMethod = policy("password", "totp")
			case "totp missing":
				c.Username = &UsernameConfiguration{Signin: true, TOTP: &UsernameTOTPConfiguration{}}
				c.Session.LastLoginMethod = policy("password", UsernameLoginMethod)
			case "history missing":
				c.Username = &UsernameConfiguration{Signin: true, TOTP: &UsernameTOTPConfiguration{}}
				c.Session.LastLoginMethodHistory = false
			}
			want := variant == "username" || variant == "phone"
			if got := identifierTOTPLastLoginRecorded(c); got != want {
				t.Fatalf("identifier TOTP recorded=%t wanted=%t", got, want)
			}
			if got := passwordTOTPPreferencesSelected(c); got != want {
				t.Fatalf("password/TOTP preferences=%t wanted=%t", got, want)
			}
		})
	}
}
