package postgres

import (
	"bytes"
	"encoding/base64"
	"testing"
	"time"

	"github.com/faustbrian/go-authentication/v2"
	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
)

func TestOAuthReauthenticationClaimBindsEachOriginal(t *testing.T) {
	spec := featureCodecSpec()
	spec.Operation = identity.OAuthReauthenticationOperation()
	spec.Binding.OperationID, spec.Binding.SchemaID = spec.Operation.OperationID, spec.Operation.SchemaID
	spec.Binding.ActorID = identity.ActorID(spec.Binding.UserID)
	encode := func(value byte) string { return base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{value}, 32)) }
	key := [32]byte{4}
	code, state, bearer := "synthetic-original-code", encode(16), encode(32)
	proof, proofWire := syntheticOAuthReauthenticationClaimGrant(t, spec.Binding, "original-grant")
	command, custody := makeOAuthReauthenticationClaimCommand(t, spec, code, state, bearer, proof)
	before, err := prepareClaim(command, key)
	if err != nil {
		t.Fatal("native callback claim rejected", err)
	}
	for _, sensitive := range []string{code, state, bearer, proofWire} {
		if bytes.Contains(before.canonical, []byte(sensitive)) || bytes.Contains(before.safeFields, []byte(sensitive)) {
			t.Fatal("the protected claim stored original credential bytes")
		}
	}
	otherProof, _ := syntheticOAuthReauthenticationClaimGrant(t, spec.Binding, "alternate-grant")
	for _, tc := range []struct {
		name, code, state, bearer string
		proof                     capability.Proof
	}{
		{"code", "synthetic-other-code", state, bearer, proof},
		{"state", code, encode(17), bearer, proof},
		{"bearer", code, state, encode(33), proof},
		{"grant", code, state, bearer, otherProof},
	} {
		t.Run(tc.name, func(t *testing.T) {
			candidate, _ := makeOAuthReauthenticationClaimCommand(t, spec, tc.code, tc.state, tc.bearer, tc.proof)
			claim, err := prepareClaim(candidate, key)
			if err != nil || bytes.Equal(claim.canonical, before.canonical) || !bytes.Equal(claim.safeFields, before.safeFields) {
				t.Fatal("changed original did not preserve scope and change only protected intent", err)
			}
		})
	}
	again, err := prepareClaim(command, key)
	if err != nil || !bytes.Equal(before.canonical, again.canonical) {
		t.Fatal("replay changed the fingerprint or consumed the callback", err)
	}
	custody.Destroy()
	if _, err = prepareClaim(command, key); err == nil {
		t.Fatal("destroyed original still produced a valid fingerprint")
	}
	ordinary, err := identity.NewFeatureSessionCommand(spec, authentication.NewBearerCredential(bearer))
	if err != nil {
		t.Fatal("ordinary fixture invalid", err)
	}
	if _, err = prepareClaim(ordinary, key); err == nil {
		t.Fatal("a bearer-only command was accepted for the native callback")
	}
}

func makeOAuthReauthenticationClaimCommand(t *testing.T, spec identity.FeatureCommandSpec, code, state, bearer string, proof capability.Proof) (identity.Command, identity.OAuthCallbackInput) {
	t.Helper()
	callback, err := identity.NewOAuthCallbackInput([]byte(code), state, identity.OAuthCallbackLimits{MaxCodeBytes: 96, StateBytes: 32})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(callback.Destroy)
	c, err := identity.NewFeatureOAuthReauthenticationCommand(spec, callback, authentication.NewBearerCredential(bearer), proof)
	if err != nil {
		t.Fatal(err)
	}
	return c, callback
}

func syntheticOAuthReauthenticationClaimGrant(t *testing.T, binding identity.CommandBinding, id string) (capability.Proof, string) {
	t.Helper()
	issued := time.Date(2026, 12, 14, 0, 0, 0, 0, time.UTC)
	signer, err := capability.NewHMACSHA256Signer("synthetic-callback", bytes.Repeat([]byte{31}, 32))
	if err != nil {
		t.Fatal(err)
	}
	limits := capability.DefaultLimits()
	wire, err := capability.Issue(t.Context(), capability.Payload{Version: 1, Issuer: "https://issuer.example", Audiences: []string{"identity"},
		Subject: string(binding.UserID), Tenant: string(binding.TenantID), Resource: "rp-original", CorrelationID: binding.CorrelationID,
		Operation: OAuthReauthenticationCallbackPurpose, ID: id, MaxUses: 1, IssuedAt: issued, NotBefore: issued, ExpiresAt: issued.Add(time.Minute)}, signer, limits)
	if err != nil {
		t.Fatal(err)
	}
	proof, err := capability.ParseProof(wire, limits)
	if err != nil {
		t.Fatal(err)
	}
	return proof, wire
}
