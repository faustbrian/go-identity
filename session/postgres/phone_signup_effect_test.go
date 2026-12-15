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

func TestPhoneSignupEffectRequiresNativeCreationWork(t *testing.T) {
	config := Config{Schema: "session_store", MaximumDuration: time.Second}
	profile := OTPAdmissionConfig{GlobalAuthorityID: "deployment", PolicyNamespace: "users", Audience: "service-a"}
	effect, err := NewPhoneSignupEffect(config, profile)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewPhoneSignupEffect(Config{}, profile); err == nil {
		t.Fatal("zero deployment configuration accepted")
	}
	for _, current := range []*PhoneSignupEffect{nil, {}, effect} {
		if _, err := current.Apply(context.Background(), kernel.Work{}, nil, identity.Command{}, nil); err == nil {
			t.Fatal("session issued without native account creation")
		}
		if _, err := current.Recover(context.Background(), kernel.RecoveryWork{}, nil); err == nil {
			t.Fatal("session recovered outside owned work")
		}
	}
	if fmt.Sprintf("%#v", effect) != "postgres.PhoneSignupEffect(redacted)" {
		t.Fatal("configuration formatting was not redacted")
	}
	if _, err := json.Marshal(effect); !errors.Is(err, session.ErrSecretSerialization) {
		t.Fatal("configuration serialized", err)
	}
	if _, err := effect.MarshalText(); !errors.Is(err, session.ErrSecretSerialization) {
		t.Fatal("configuration exported as text", err)
	}
}
