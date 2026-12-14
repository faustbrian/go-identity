package postgres

import (
	"bytes"
	"context"
	"encoding/base64"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v2"
	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	identitypostgres "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/risk"
)

func TestOAuthReauthenticationCountersPreserveJointOriginalCustody(t *testing.T) {
	cfg := protectedConfig(t)
	disabled, err := NewRepository(cfg)
	if err != nil {
		t.Fatal(err)
	}
	cfg.CommandCounters.Policy, err = cfg.CommandCounters.Policy.WithOAuthReauthentication()
	if err != nil {
		t.Fatal(err)
	}
	r, err := NewRepository(cfg)
	if err != nil {
		t.Fatal(err)
	}
	s, _ := protectedCommand(t, "counter-tenant").Feature()
	s.Operation = identity.OAuthReauthenticationOperation()
	s.Binding.OperationID, s.Binding.SchemaID, s.Binding.RecordID = s.Operation.OperationID, s.Operation.SchemaID, string(s.Binding.CommandID)
	at := time.Date(2026, 12, 14, 1, 0, 0, 0, time.UTC)
	state := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{27}, 32))
	bearer := auth.NewBearerCredential(base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{29}, 32)))
	input, err := identity.NewOAuthCallbackInput([]byte("synthetic-counter-code"), state, identity.OAuthCallbackLimits{MaxCodeBytes: 64, StateBytes: 32})
	if err != nil {
		t.Fatal(err)
	}
	defer input.Destroy()
	proof := oauthReauthenticationCounterProof(t, s.Binding, at)
	original, err := identity.NewFeatureOAuthReauthenticationCommand(s, input, bearer, proof)
	if err != nil {
		t.Fatal(err)
	}
	subject := risk.Subject{User: "subject", Session: "original-session", Network: "2001:db8::1"}
	if _, _, err := disabled.PrepareCommandCounters(original, subject, at); err == nil {
		t.Fatal("the unselected policy admitted the callback")
	}
	mapped, plan, err := r.PrepareCommandCounters(original, subject, at)
	if err != nil {
		t.Fatal("selected callback preparation failed", err)
	}
	spec, ok := mapped.OAuthReauthenticationFeature()
	gotBearer, bearerOK := mapped.SessionToken()
	gotProof, proofOK := mapped.OAuthReauthenticationCapabilityProof()
	gotInput, inputOK := mapped.OAuthReauthenticationInput()
	if !ok || !bearerOK || !proofOK || !inputOK || spec.Binding != s.Binding || spec.Operation != s.Operation || gotBearer.Token() != bearer.Token() || gotProof != proof {
		t.Fatal("counter mapping discarded or replaced original custody")
	}
	if err := gotInput.Use(t.Context(), func(_ context.Context, code, submittedState []byte) error {
		if string(code) != "synthetic-counter-code" || string(submittedState) != state {
			t.Fatal("counter mapping changed the original callback")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if restored, err := r.restoreCounter(mapped, plan); err != nil || restored.subject != subject || !restored.command.Bindings().PreparedAt.Equal(at) {
		t.Fatal("counter subject or original clock changed", err)
	}
	bare, err := identity.NewFeatureSessionCommand(spec, bearer)
	if err != nil || r.ValidateCommandCounters(bare, plan) == nil {
		t.Fatal("a bearer-only callback restored the original counter plan", err)
	}
}

func oauthReauthenticationCounterProof(t *testing.T, binding identity.CommandBinding, at time.Time) capability.Proof {
	t.Helper()
	signer, err := capability.NewHMACSHA256Signer("synthetic-counter-issuer", bytes.Repeat([]byte{31}, 32))
	if err != nil {
		t.Fatal(err)
	}
	limits := capability.DefaultLimits()
	wire, err := capability.Issue(t.Context(), capability.Payload{Version: 1, Issuer: "https://issuer.example", Audiences: []string{"identity"},
		Subject: string(binding.UserID), Tenant: string(binding.TenantID), Resource: "rp-original", CorrelationID: binding.CorrelationID,
		Operation: identitypostgres.OAuthReauthenticationCallbackPurpose, ID: "synthetic-counter-grant", MaxUses: 1, IssuedAt: at, NotBefore: at, ExpiresAt: at.Add(time.Minute)}, signer, limits)
	if err != nil {
		t.Fatal(err)
	}
	proof, err := capability.ParseProof(wire, limits)
	if err != nil {
		t.Fatal(err)
	}
	return proof
}
