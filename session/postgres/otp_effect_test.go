package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
)

func TestOTPSigninEffectRequiresTrustedConfigurationAndLiveWork(t *testing.T) {
	profile := OTPAdmissionConfig{GlobalAuthorityID: "deployment", PolicyNamespace: "users", Audience: "service-a"}
	config := Config{Schema: "session_store", MaximumDuration: time.Second}
	for _, c := range []Config{{}, {Schema: "identity", MaximumDuration: time.Second}, {Schema: "session_store", MaximumDuration: 2 * time.Minute}} {
		if effect, err := NewOTPSigninEffect(c, profile); effect != nil || err == nil {
			t.Fatal("invalid effect configuration admitted")
		}
	}
	if effect, err := NewOTPSigninEffect(config, OTPAdmissionConfig{}); effect != nil || err == nil {
		t.Fatal("zero owner profile admitted")
	}
	effect, err := NewOTPSigninEffect(config, profile)
	if err != nil {
		t.Fatal(err)
	}
	for _, current := range []*OTPSigninEffect{nil, {}, effect} {
		if _, err := current.Apply(context.Background(), kernel.Work{}, nil, identity.Command{}, kernel.RecipientRecord{}); err == nil {
			t.Fatal("unowned work enabled session issuance")
		}
		if _, err := current.Recover(context.Background(), kernel.RecoveryWork{}, nil); err == nil {
			t.Fatal("unowned work enabled recovery")
		}
	}
	if _, err := effect.Apply(nil, kernel.Work{}, nil, identity.Command{}, kernel.RecipientRecord{}); err == nil {
		t.Fatal("nil context admitted")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := effect.Apply(ctx, kernel.Work{}, nil, identity.Command{}, kernel.RecipientRecord{}); err == nil {
		t.Fatal("cancelled unowned work admitted")
	}
	_, err = (OTPIssueMigrationSource{Schema: "session_store", Version: 29}).Load(ctx)
	if !errors.Is(err, context.Canceled) {
		t.Fatal("migration cancellation lost", err)
	}
}

func TestOTPSigninEffectNoImplicitDisclosure(t *testing.T) {
	effect, err := NewOTPSigninEffect(Config{Schema: "session_store", MaximumDuration: time.Second}, OTPAdmissionConfig{GlobalAuthorityID: "deployment", PolicyNamespace: "users", Audience: "service-a"})
	if err != nil {
		t.Fatal(err)
	}
	if fmt.Sprintf("%#v", effect) != "postgres.OTPSigninEffect(redacted)" {
		t.Fatal("implicit formatting exposes deployment configuration")
	}
	if _, err := json.Marshal(effect); !errors.Is(err, session.ErrSecretSerialization) {
		t.Fatal("implicit JSON export admitted")
	}
	if _, err := effect.MarshalText(); !errors.Is(err, session.ErrSecretSerialization) {
		t.Fatal("implicit text export admitted")
	}
}

func TestOTPSigninEffectLastLoginMethodRequiresAllowedMethod(t *testing.T) {
	config := Config{Schema: "session_store", MaximumDuration: time.Second}
	profile := OTPAdmissionConfig{GlobalAuthorityID: "deployment", PolicyNamespace: "users", Audience: "service-a"}
	policy, err := session.NewLastLoginMethodPolicy(session.LastLoginMethodPolicyConfig{
		Namespace: "application", NoticeVersion: "notice-v1", Retention: time.Hour, Methods: []session.LoginMethodID{"password", "email-otp"},
	})
	if err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		policy session.LastLoginMethodPolicy
		method session.LoginMethodID
	}{"zero policy": {session.LastLoginMethodPolicy{}, "email-otp"}, "unselected method": {policy, "phone-otp"}, "empty method": {policy, ""}} {
		if effect, err := NewOTPSigninEffectWithLastLoginMethod(config, profile, tc.policy, tc.method); effect != nil || !errors.Is(err, session.ErrInvalidSessionCommand) {
			t.Fatal("OTP recorder accepted an unselected method", name, err)
		}
	}
	effect, err := NewOTPSigninEffectWithLastLoginMethod(config, profile, policy, "email-otp")
	if effect == nil || err != nil || effect.lastLogin == nil || effect.method != "email-otp" {
		t.Fatal("selected email OTP method was not recorded", err)
	}
}

// Only OTP signin operations record; the phone-signup registration the same
// effect serves writes nothing.
func TestOTPSigninEffectRecordsOnlySignins(t *testing.T) {
	if !recordsLastLoginMethod("identity.otp.signin") || !recordsLastLoginMethod("identity.phone.signin") {
		t.Fatal("an OTP signin would not record its method")
	}
	if recordsLastLoginMethod(phoneSignupSessionOperation().OperationID) || recordsLastLoginMethod("identity.otp.send") || recordsLastLoginMethod("") {
		t.Fatal("a non-signin OTP operation would record a method")
	}
}
