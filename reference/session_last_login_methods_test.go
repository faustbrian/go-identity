package reference

import (
	"testing"
	"time"

	magicpg "github.com/faustbrian/go-identity/magiclink/postgres"
	otppg "github.com/faustbrian/go-identity/otp/postgres"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
)

// A durable policy is refused unless every configured method has a wired
// recording owner, so none is silently never recorded.
func TestLastLoginMethodsRequireRecordingOwners(t *testing.T) {
	policy := func(methods ...session.LoginMethodID) *session.LastLoginMethodPolicy {
		p, err := session.NewLastLoginMethodPolicy(session.LastLoginMethodPolicyConfig{Namespace: "app", NoticeVersion: "v1", Retention: time.Hour, Methods: methods})
		if err != nil {
			t.Fatal(err)
		}
		return &p
	}
	config := func(p *session.LastLoginMethodPolicy, signin bool, schema string) StoreConfiguration {
		c := StoreConfiguration{Session: &SessionConfiguration{LastLoginMethod: p, LastLoginMethodHistory: true}}
		c.Session.Native.Execution.Repository = sessionpg.Config{Schema: "session_store"}
		if signin {
			c.OTP = &OTPSendConfiguration{Signin: &otppg.SigninConfig{Session: sessionpg.Config{Schema: schema}}}
		}
		return c
	}
	passkey := func(c StoreConfiguration, totp bool) StoreConfiguration {
		c.Passkey = &PasskeyConfiguration{}
		if totp {
			c.Passkey.TOTP = &PasskeyTOTPConfiguration{}
		}
		return c
	}
	phone := func(c StoreConfiguration, totp bool) StoreConfiguration {
		c.PhoneOTPSignin = &PhoneOTPSigninConfiguration{}
		if totp {
			c.PhoneOTPSignin.TOTP = &PhoneOTPTOTPConfiguration{}
		}
		return c
	}
	magicLink := func(c StoreConfiguration, schema string, mfa bool) StoreConfiguration {
		c.MagicLink = &MagicLinkConfiguration{Consume: &magicpg.ConsumeConfig{}}
		c.MagicLink.Request.Session.Schema = schema
		if mfa {
			c.MagicLink.Consume.MFA = &magicpg.MFAChallengeConfig{}
		}
		return c
	}
	for name, tc := range map[string]struct {
		c  StoreConfiguration
		ok bool
	}{
		"password":                  {config(policy("password"), false, ""), true},
		"email otp wired":           {config(policy("password", EmailOTPLoginMethod), true, "session_store"), true},
		"email otp without owner":   {config(policy("password", EmailOTPLoginMethod), false, ""), false},
		"email otp other store":     {config(policy("password", EmailOTPLoginMethod), true, "other_store"), false},
		"phone otp without owner":   {config(policy("password", PhoneOTPLoginMethod), true, "session_store"), false},
		"phone otp wired":           {phone(config(policy("password", PhoneOTPLoginMethod), true, "session_store"), false), true},
		"phone otp other store":     {phone(config(policy("password", PhoneOTPLoginMethod), true, "other_store"), false), false},
		"phone otp totp challenge":  {phone(config(policy("password", PhoneOTPLoginMethod), true, "session_store"), true), false},
		"passkey wired":             {passkey(config(policy("password", PasskeyLoginMethod), false, ""), false), true},
		"passkey without owner":     {config(policy("password", PasskeyLoginMethod), false, ""), false},
		"passkey totp challenge":    {passkey(config(policy("password", PasskeyLoginMethod), false, ""), true), false},
		"magic link wired":          {magicLink(config(policy("password", MagicLinkLoginMethod), false, ""), "session_store", false), true},
		"magic link without owner":  {config(policy("password", MagicLinkLoginMethod), false, ""), false},
		"magic link other store":    {magicLink(config(policy("password", MagicLinkLoginMethod), false, ""), "other_store", false), false},
		"magic link mfa challenge":  {magicLink(config(policy("password", MagicLinkLoginMethod), false, ""), "session_store", true), false},
		"unknown provider":          {config(policy("password", "oidc:custom"), true, "session_store"), false},
		"totp without password mfa": {config(policy("password", "totp"), false, ""), false},
	} {
		if got := lastLoginMethodsRecorded(tc.c); got != tc.ok {
			t.Fatal("recording-owner check misjudged", name)
		}
	}
}
