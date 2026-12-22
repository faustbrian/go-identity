package postgres

import (
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
)

func TestPasswordTOTPLastLoginMethodRequiresExplicitCompletedNativeProfile(t *testing.T) {
	c := Config{Schema: "session_store", MaximumDuration: time.Second}
	p := IdentifierAdmissionConfig{GlobalAuthorityID: "deployment", PolicyNamespace: "users", Audience: "service-a", AuthenticationMethod: "password", CredentialKind: identity.CredentialPassword, CredentialOwner: "identity/password"}
	policy := func(method session.LoginMethodID) session.LastLoginMethodPolicy {
		t.Helper()
		out, err := session.NewLastLoginMethodPolicy(session.LastLoginMethodPolicyConfig{
			Namespace: "application", NoticeVersion: "explicit-v1", Methods: []session.LoginMethodID{method}, Retention: time.Hour,
		})
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	for _, selected := range []session.LastLoginMethodPolicy{{}, policy("password"), policy("otp")} {
		if effect, err := NewMFAPasswordTOTPCompletionEffectWithLastLoginMethod(c, p, selected); effect != nil || !errors.Is(err, session.ErrInvalidSessionCommand) {
			t.Fatal("inactive or foreign method selected TOTP observation", err)
		}
	}
	effect, err := NewMFAPasswordTOTPCompletionEffectWithLastLoginMethod(c, p, policy("totp"))
	if err != nil || effect == nil || effect.lastLogin == nil || !effect.lastLogin.Allows("totp") {
		t.Fatal("explicit password/TOTP completion tracking unavailable", err)
	}
	//glippy:ignore nil-flow -- this test proves zero Work without a native owner is rejected.
	if _, err := effect.Apply(t.Context(), kernel.Work{}, nil, identity.Command{}, kernel.RecipientRecord{}, mfapg.LockedTOTPCompletion{}); err == nil {
		t.Fatal("tracking bypassed actual same-Work recorded factor completion")
	}
	ordinary, err := NewMFAPasswordTOTPCompletionEffect(c, p)
	if err != nil || ordinary.lastLogin != nil {
		t.Fatal("ordinary completion implicitly selected durable tracking")
	}
	p.AuthenticationMethod = "email-otp"
	if effect, err := NewMFAPasswordTOTPCompletionEffectWithLastLoginMethod(c, p, policy("totp")); err == nil || effect != nil {
		t.Fatal("foreign primary selected password/TOTP observation")
	}
}
