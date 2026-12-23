package reference

import (
	"testing"
	"time"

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
	for name, tc := range map[string]struct {
		c  StoreConfiguration
		ok bool
	}{
		"password":                  {config(policy("password"), false, ""), true},
		"email otp wired":           {config(policy("password", EmailOTPLoginMethod), true, "session_store"), true},
		"email otp without owner":   {config(policy("password", EmailOTPLoginMethod), false, ""), false},
		"email otp other store":     {config(policy("password", EmailOTPLoginMethod), true, "other_store"), false},
		"phone otp not yet wired":   {config(policy("password", "phone-otp"), true, "session_store"), false},
		"unknown provider":          {config(policy("password", "oidc:custom"), true, "session_store"), false},
		"totp without password mfa": {config(policy("password", "totp"), false, ""), false},
	} {
		if got := lastLoginMethodsRecorded(tc.c); got != tc.ok {
			t.Fatal("recording-owner check misjudged", name)
		}
	}
}
