package postgres

import (
	"bytes"
	"encoding/base64"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v2"
	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/risk"
	primitive "github.com/faustbrian/go-password/v2"
)

func TestRequiredPasswordChangeCounterMappingPreservesOriginalJointCustody(t *testing.T) {
	r, err := NewRepository(protectedConfig(t))
	if err != nil {
		t.Fatal(err)
	}
	s, _ := protectedCommand(t, "counter-tenant").Feature()
	s.Operation = identity.RequiredPasswordChangeOperation()
	s.Binding.OperationID, s.Binding.SchemaID = s.Operation.OperationID, s.Operation.SchemaID
	at := time.Now().UTC().Truncate(time.Microsecond)
	signer, err := capability.NewHMACSHA256Signer("counter-test", bytes.Repeat([]byte{27}, 32))
	if err != nil {
		t.Fatal(err)
	}
	wire, err := capability.Issue(t.Context(), capability.Payload{Version: 1, Issuer: "https://issuer.test", Audiences: []string{"identity"}, Subject: string(s.Binding.UserID), Tenant: string(s.Binding.TenantID), Resource: "password/required-changes/child", Operation: s.Operation.OperationID, ID: "required-change-child", MaxUses: 1, IssuedAt: at.Truncate(time.Second), NotBefore: at.Truncate(time.Second), ExpiresAt: at.Truncate(time.Second).Add(time.Minute)}, signer, capability.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	proof, err := capability.ParseProof(wire, capability.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	secret, err := primitive.NewSecret([]byte("synthetic-password-candidate"))
	if err != nil {
		t.Fatal(err)
	}
	defer secret.Destroy()
	cookie := auth.NewBearerCredential(base64.RawURLEncoding.EncodeToString(make([]byte, 32)))
	input, err := identity.NewFeatureRequiredPasswordChangeInputCommand(s, secret, proof, cookie)
	if err != nil {
		t.Fatal(err)
	}
	subject := risk.Subject{User: string(s.Binding.UserID), Network: "127.0.0.1"}
	mapped, plan, err := r.PrepareRequiredPasswordChangeCommandCounters(input, subject, "required-change-child", at)
	if err != nil || r.ValidateCommandCounters(mapped, plan) != nil {
		t.Fatal("selected native capability counters rejected", err)
	}
	password, original, browser, ok := mapped.RequiredPasswordChangeInputCustody()
	if !ok || password.Len() != secret.Len() || original.ValidateBounds(32, 16384) != nil || browser.Token() != cookie.Token() {
		t.Fatal("counter mapping dropped original input custody")
	}
	metadata, _ := mapped.RequiredPasswordChangeInputFeature()
	generated, _ := identity.NewFeatureRequiredPasswordChangeCommand(metadata, "prepared-verifier", proof, cookie)
	if err := r.ValidateCommandCounters(generated, plan); err != nil {
		t.Fatal("hash generation changed original counter preparation", err)
	}
	scalar, _ := identity.NewFeatureCommand(metadata)
	if r.ValidateCommandCounters(scalar, plan) == nil {
		t.Fatal("scalar-only required change acquired counter allowance")
	}
	for i := range metadata.Fields {
		if metadata.Fields[i].Name == "counter.capability" {
			metadata.Fields[i].Value.Text = "other-child"
		}
	}
	foreign, _ := identity.NewFeatureRequiredPasswordChangeCommand(metadata, "prepared-verifier", proof, cookie)
	if r.ValidateCommandCounters(foreign, plan) == nil {
		t.Fatal("foreign original capability reused counter scope")
	}
	if _, _, err := r.PrepareCommandCounters(input, risk.Subject{User: subject.User, Session: "claimed-session", Network: subject.Network}, at); err == nil {
		t.Fatal("required profile borrowed ordinary session preparation")
	}
}
