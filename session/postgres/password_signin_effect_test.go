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

func TestPasswordSigninEffectRequiresNativeWork(t *testing.T) {
	c := Config{Schema: "session_store", MaximumDuration: time.Second}
	p := IdentifierAdmissionConfig{GlobalAuthorityID: "deployment", PolicyNamespace: "users", Audience: "service-a", AuthenticationMethod: "password", CredentialKind: identity.CredentialPassword, CredentialOwner: "identity/password"}
	for _, config := range []Config{{}, {Schema: "identity", MaximumDuration: time.Second}, {Schema: "session_store", MaximumDuration: 2 * time.Minute}} {
		if e, err := NewPasswordSigninEffect(config, p); e != nil || err == nil {
			t.Fatal("invalid configuration admitted")
		}
	}
	if e, err := NewPasswordSigninEffect(c, IdentifierAdmissionConfig{}); e != nil || err == nil {
		t.Fatal("zero profile admitted")
	}
	e, err := NewPasswordSigninEffect(c, p)
	if err != nil {
		t.Fatal(err)
	}
	for _, effect := range []*PasswordSigninEffect{nil, {}, e} {
		if err := effect.PrepareHashUpgrade(context.Background(), kernel.Work{}, nil, identity.Command{}, kernel.RecipientRecord{}); err == nil {
			t.Fatal("unowned predecessor reservation admitted")
		}
		if _, err := effect.ApplyHashUpgrade(context.Background(), kernel.Work{}, nil, identity.Command{}, session.PreAuthTransaction{}); err == nil {
			t.Fatal("unowned successor issuance admitted")
		}
		if _, err := effect.Apply(context.Background(), kernel.Work{}, nil, identity.Command{}, kernel.RecipientRecord{}, session.PreAuthTransaction{}); err == nil {
			t.Fatal("unowned issuance admitted")
		}
		if _, err := effect.Recover(context.Background(), kernel.RecoveryWork{}, nil); err == nil {
			t.Fatal("unowned recovery admitted")
		}
	}
	if fmt.Sprintf("%#v", e) != "postgres.PasswordSigninEffect(redacted)" {
		t.Fatal("configuration disclosed")
	}
	if _, err := json.Marshal(e); !errors.Is(err, session.ErrSecretSerialization) {
		t.Fatal("configuration serialized")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := (PasswordSigninMigrationSource{Schema: "session_store", Version: 33}).Load(ctx); !errors.Is(err, context.Canceled) {
		t.Fatal("migration cancellation lost", err)
	}
}

func TestPasswordSigninEffectLastLoginMethodRequiresExplicitPasswordSelection(t *testing.T) {
	c := Config{Schema: "session_store", MaximumDuration: time.Second}
	p := IdentifierAdmissionConfig{GlobalAuthorityID: "deployment", PolicyNamespace: "users", Audience: "service-a", AuthenticationMethod: "password", CredentialKind: identity.CredentialPassword, CredentialOwner: "identity/password"}
	makePolicy := func(method session.LoginMethodID) session.LastLoginMethodPolicy {
		t.Helper()
		policy, err := session.NewLastLoginMethodPolicy(session.LastLoginMethodPolicyConfig{
			Namespace: "application", NoticeVersion: "notice-v1", Retention: time.Hour, Methods: []session.LoginMethodID{method},
		})
		if err != nil {
			t.Fatal(err)
		}
		return policy
	}
	for _, policy := range []session.LastLoginMethodPolicy{{}, makePolicy("otp")} {
		if effect, err := NewPasswordSigninEffectWithLastLoginMethod(c, p, policy); effect != nil || !errors.Is(err, session.ErrInvalidSessionCommand) {
			t.Fatal("inactive or foreign login method selected a password recorder", err)
		}
	}
	effect, err := NewPasswordSigninEffectWithLastLoginMethod(c, p, makePolicy("password"))
	if effect == nil || err != nil {
		t.Fatal("explicit password policy was not selectable", err)
	}
	if _, err := effect.Apply(t.Context(), kernel.Work{}, nil, identity.Command{}, kernel.RecipientRecord{}, session.PreAuthTransaction{}); err == nil {
		t.Fatal("recording selection bypassed native command custody")
	}
}

func TestIdentifierPasswordSigninEffectLastLoginMethodRequiresItsOperationAndMethod(t *testing.T) {
	c := Config{Schema: "session_store", MaximumDuration: time.Second}
	p := IdentifierAdmissionConfig{GlobalAuthorityID: "deployment", PolicyNamespace: "users", Audience: "service-a", AuthenticationMethod: "password", CredentialKind: identity.CredentialPassword, CredentialOwner: "identity/password"}
	policy, err := session.NewLastLoginMethodPolicy(session.LastLoginMethodPolicyConfig{
		Namespace: "application", NoticeVersion: "notice-v1", Retention: time.Hour, Methods: []session.LoginMethodID{"username", "phone-password"},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, refused := range []struct {
		name, operation string
		policy          session.LastLoginMethodPolicy
		method          session.LoginMethodID
	}{
		{"email operation", "identity.password.signin", policy, "username"},
		{"unknown operation", "identity.username.signup", policy, "username"},
		{"empty operation", "", policy, "username"},
		{"disallowed method", "identity.username.signin", policy, "password"},
		{"empty method", "identity.phone.password-signin", policy, ""},
		{"inactive policy", "identity.username.signin", session.LastLoginMethodPolicy{}, "username"},
	} {
		if effect, err := NewIdentifierPasswordSigninEffectWithLastLoginMethod(c, p, refused.policy, refused.operation, refused.method); effect != nil || !errors.Is(err, session.ErrInvalidSessionCommand) {
			t.Fatal("identifier last-login recorder accepted", refused.name, err)
		}
	}
	for _, selected := range []struct {
		operation string
		method    session.LoginMethodID
	}{{"identity.username.signin", "username"}, {"identity.phone.password-signin", "phone-password"}} {
		if effect, err := NewIdentifierPasswordSigninEffectWithLastLoginMethod(c, p, policy, selected.operation, selected.method); effect == nil || err != nil {
			t.Fatal("identifier last-login recorder refused", selected.operation, err)
		}
	}
}
