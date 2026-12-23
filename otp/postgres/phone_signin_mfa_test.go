package postgres

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	issuerpg "github.com/faustbrian/go-capability/postgres/identity"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	"github.com/faustbrian/go-identity/otp"
	"github.com/faustbrian/go-identity/session"
)

func TestPhoneMFASigninRequiresExplicitNativeComposition(t *testing.T) {
	if service, err := NewPhoneMFASigninService(nil, PhoneSigninConfig{}, PhoneMFAChallengeConfig{}, nil); err == nil || service != nil {
		t.Fatal("zero configuration selected phone-MFA continuation")
	}
}

// A receipt-free failure keeps only a definite Forbidden; every other cause
// stays Unknown so callers recover instead of assuming nothing committed.
func TestPhoneMFAResultWithoutReceipt(t *testing.T) {
	b := identity.CommandBinding{CommandID: "AQEBAQEBAQEBAQEBAQEBAQ"}
	for name, c := range map[string]struct {
		dependency error
		forbidden  bool
	}{
		"forbidden":         {identity.ForbiddenError{}, true},
		"unavailable":       {identity.UnavailableError{}, false},
		"wrapped-forbidden": {fmt.Errorf("fence: %w", identity.ForbiddenError{}), true},
		"none":              {nil, false},
	} {
		t.Run(name, func(t *testing.T) {
			out, err := phoneMFAResult(context.Background(), otp.SigninResult{}, b, identity.CommandResult{}, c.dependency, mfa.PartialAuthContinuation{}, issuerpg.PreparedIssuance{})
			var forbidden identity.ForbiddenError
			var unknown identity.UnknownCommitError
			if out.Continuation != nil || out.SessionID != "" {
				t.Fatal("receipt-free failure produced a continuation or session")
			}
			if c.forbidden != errors.As(err, &forbidden) || !c.forbidden && !errors.As(err, &unknown) {
				t.Fatal("receipt-free failure misclassified", err)
			}
		})
	}
}

func TestPhoneMFASigninServiceRefusesLastLoginSelection(t *testing.T) {
	policy, err := session.NewLastLoginMethodPolicy(session.LastLoginMethodPolicyConfig{
		Namespace: "application", NoticeVersion: "notice-v1", Retention: time.Hour, Methods: []session.LoginMethodID{"password", "phone-otp"},
	})
	if err != nil {
		t.Fatal(err)
	}
	for name, signin := range map[string]SigninConfig{
		"selected":    {LastLoginMethod: &policy, LastLoginMethodID: "phone-otp"},
		"method only": {LastLoginMethodID: "phone-otp"},
		"policy only": {LastLoginMethod: &policy},
	} {
		if phoneMFALastLoginUnselected(signin) {
			t.Fatal("phone MFA last-login selection judged unselected", name)
		}
		valid := PhoneMFAChallengeConfig{IssuerURL: "https://identity.example", Lifetime: time.Minute, MaxAttempts: 3}
		if service, err := NewPhoneMFASigninService(nil, PhoneSigninConfig{Signin: signin}, valid, nil); service != nil || !errors.Is(err, ErrInvalidConfiguration) {
			t.Fatal("phone MFA signin accepted a last-login selection", name, err)
		}
	}
	if !phoneMFALastLoginUnselected(SigninConfig{}) {
		t.Fatal("unselected phone MFA signin refused")
	}
}
