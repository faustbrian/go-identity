package postgres

import (
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

// The OTP and security-key completions record exactly their own method, and
// only when the policy allows it; the ordinary constructors record nothing,
// and a foreign primary cannot select observation.
func TestPasswordOTPAndSecurityKeyLastLoginMethodRequireExplicitCompletedNativeProfile(t *testing.T) {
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
	for _, method := range []session.LoginMethodID{"otp", "security-key"} {
		selectFor := func(c Config, p IdentifierAdmissionConfig, selected session.LastLoginMethodPolicy) (*MFATOTPCompletionEffect, error) {
			if method == "otp" {
				e, err := NewMFAPasswordOTPCompletionEffectWithLastLoginMethod(c, p, selected)
				if e == nil {
					return nil, err
				}
				return e.native, err
			}
			e, err := NewMFAPasswordSecurityKeyCompletionEffectWithLastLoginMethod(c, p, selected)
			if e == nil {
				return nil, err
			}
			return e.native, err
		}
		others := []session.LastLoginMethodPolicy{{}, policy("password"), policy("totp")}
		if method == "otp" {
			others = append(others, policy("security-key"))
		} else {
			others = append(others, policy("otp"))
		}
		for _, selected := range others {
			if effect, err := selectFor(c, p, selected); effect != nil || !errors.Is(err, session.ErrInvalidSessionCommand) {
				t.Fatal(method, "an inactive or foreign method selected the observation", err)
			}
		}
		effect, err := selectFor(c, p, policy(method))
		if err != nil || effect == nil || effect.lastLogin == nil || !effect.lastLogin.Allows(method) || effect.lastLoginMethod != method {
			t.Fatal(method, "explicit completion tracking unavailable or recording another method", err)
		}
		foreign := p
		foreign.AuthenticationMethod = "email-otp"
		if effect, err := selectFor(c, foreign, policy(method)); err == nil || effect != nil {
			t.Fatal(method, "a foreign primary selected the observation")
		}
	}
	ordinaryOTP, err := NewMFAPasswordOTPCompletionEffect(c, p)
	if err != nil || ordinaryOTP.native.lastLogin != nil {
		t.Fatal("the ordinary OTP completion implicitly selected durable tracking", err)
	}
	ordinaryKey, err := NewMFAPasswordSecurityKeyCompletionEffect(c, p)
	if err != nil || ordinaryKey.native.lastLogin != nil {
		t.Fatal("the ordinary security-key completion implicitly selected durable tracking", err)
	}
	totp, err := NewMFAPasswordTOTPCompletionEffectWithLastLoginMethod(c, p, policy("totp"))
	if err != nil || totp.lastLoginMethod != "totp" {
		t.Fatal("the TOTP completion no longer records totp", err)
	}
}
