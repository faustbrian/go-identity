package magiclinkpostgres

import (
	"testing"
	"time"

	"github.com/faustbrian/go-identity/session"
)

func TestConsumeLastLoginSelectionRequiresAllowedMethod(t *testing.T) {
	policy, err := session.NewLastLoginMethodPolicy(session.LastLoginMethodPolicyConfig{
		Namespace: "application", NoticeVersion: "notice-v1", Retention: time.Hour, Methods: []session.LoginMethodID{"password", "magic-link"},
	})
	if err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		config ConsumeConfig
		want   bool
	}{
		"unselected":        {ConsumeConfig{}, true},
		"selected":          {ConsumeConfig{LastLoginMethod: &policy, LastLoginMethodID: "magic-link"}, true},
		"method only":       {ConsumeConfig{LastLoginMethodID: "magic-link"}, false},
		"policy only":       {ConsumeConfig{LastLoginMethod: &policy}, false},
		"disallowed method": {ConsumeConfig{LastLoginMethod: &policy, LastLoginMethodID: "passkey"}, false},
		"mfa challenge":     {ConsumeConfig{LastLoginMethod: &policy, LastLoginMethodID: "magic-link", MFA: &MFAChallengeConfig{Lifetime: time.Minute, MaxAttempts: 3}}, false},
		"mfa unselected":    {ConsumeConfig{MFA: &MFAChallengeConfig{Lifetime: time.Minute, MaxAttempts: 3}}, true},
		"zero policy":       {ConsumeConfig{LastLoginMethod: &session.LastLoginMethodPolicy{}, LastLoginMethodID: "magic-link"}, false},
	} {
		if got := validLastLoginSelection(tc.config); got != tc.want {
			t.Fatal(name, got)
		}
	}
}
