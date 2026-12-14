package identity_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"strings"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v2"
	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
)

func oauthReauthenticationCommandFixture(t *testing.T) (identity.FeatureCommandSpec, identity.OAuthCallbackInput, string, auth.BearerCredential, capability.Proof, string) {
	t.Helper()
	spec := passwordHashFeatureSpec()
	spec.Operation = identity.FeatureOperation{Owner: "identity/oauth", OperationID: "identity.oauth.reauthenticate", SchemaID: "identity.oauth.reauthenticate.rp-v1",
		SchemaVersion: 1, SubjectRequirement: identity.FeatureSubjectUser, RecordRequirement: identity.FeatureRecordRequired}
	spec.Binding.OperationID, spec.Binding.SchemaID = spec.Operation.OperationID, spec.Operation.SchemaID
	spec.Binding.ActorID, spec.Binding.ActorKind = identity.ActorID(spec.Binding.UserID), authorization.SubjectUser
	state := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{27}, 32))
	input, err := identity.NewOAuthCallbackInput([]byte("synthetic-original-oauth-code"), state, identity.OAuthCallbackLimits{MaxCodeBytes: 96, StateBytes: 32})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(input.Destroy)
	bearer := auth.NewBearerCredential(base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{64}, 32)))
	issued := time.Date(2026, 12, 14, 0, 0, 0, 0, time.UTC)
	signer, err := capability.NewHMACSHA256Signer("synthetic-callback", bytes.Repeat([]byte{31}, 32))
	if err != nil {
		t.Fatal(err)
	}
	limits := capability.DefaultLimits()
	wire, err := capability.Issue(t.Context(), capability.Payload{Version: 1, Issuer: "https://issuer.example", Audiences: []string{"identity"},
		Subject: string(spec.Binding.UserID), Tenant: string(spec.Binding.TenantID), Resource: "original-rp-transaction", CorrelationID: spec.Binding.CorrelationID,
		Operation: "identity.oauth.reauthentication-callback", ID: "synthetic-callback-grant", MaxUses: 1, IssuedAt: issued, NotBefore: issued, ExpiresAt: issued.Add(time.Minute)}, signer, limits)
	if err != nil {
		t.Fatal(err)
	}
	proof, err := capability.ParseProof(wire, limits)
	if err != nil {
		t.Fatal(err)
	}
	return spec, input, state, bearer, proof, wire
}

func TestOAuthReauthenticationCommandKeepsJointOriginalCustody(t *testing.T) {
	spec, input, state, bearer, proof, wire := oauthReauthenticationCommandFixture(t)
	command, err := identity.NewFeatureOAuthReauthenticationCommand(spec, input, bearer, proof)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := command.Feature(); ok {
		t.Fatal("legacy feature metadata omitted the compound callback custody")
	}
	if got, ok := command.OAuthReauthenticationFeature(); !ok || got.Binding != spec.Binding || got.Operation != spec.Operation {
		t.Fatal("the native projection did not preserve the exact new operation")
	}
	if _, ok := command.PreAuthCookie(); ok {
		t.Fatal("the callback acquired pre-authentication custody")
	}
	if got, ok := command.SessionToken(); !ok || got.Token() != bearer.Token() {
		t.Fatal("the callback did not retain the exact original session bearer")
	}
	got, ok := command.OAuthReauthenticationInput()
	if !ok || got.Use(t.Context(), func(_ context.Context, code, submittedState []byte) error {
		if string(code) != "synthetic-original-oauth-code" || string(submittedState) != state {
			t.Fatal("the original code or state was replaced")
		}
		return nil
	}) != nil {
		t.Fatal("live original code/state custody is missing")
	}
	retained, ok := command.OAuthReauthenticationCapabilityProof()
	key, path := [32]byte{1}, "oauth_reauthentication.capability"
	wantGrant, wantErr := proof.CommandDigest(key, path, 4096)
	gotGrant, gotErr := retained.CommandDigest(key, path, 4096)
	if !ok || wantErr != nil || gotErr != nil || gotGrant != wantGrant {
		t.Fatal("the original callback grant was replaced")
	}
	diagnostic := fmt.Sprintf("%#v", struct{ command identity.Command }{command: command})
	for _, sensitive := range []string{"synthetic-original-oauth-code", state, bearer.Token(), wire} {
		if strings.Contains(diagnostic, sensitive) {
			t.Fatal("compound callback custody entered diagnostics")
		}
	}
	input.Destroy()
	if err := got.Use(t.Context(), func(context.Context, []byte, []byte) error { t.Fatal("destroyed original revived"); return nil }); err == nil {
		t.Fatal("callback custody lost the original destruction boundary")
	}
}

func TestOAuthReauthenticationCommandRejectsOtherScopesAndMissingCustody(t *testing.T) {
	spec, input, _, bearer, proof, _ := oauthReauthenticationCommandFixture(t)
	ordinary, err := identity.NewFeatureSessionCommand(spec, bearer)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := ordinary.OAuthReauthenticationInput(); ok {
		t.Fatal("a plain bearer command acquired callback custody")
	}
	for _, edit := range []func(*identity.FeatureCommandSpec){
		func(s *identity.FeatureCommandSpec) { s.Binding.ActorID = "other" },
		func(s *identity.FeatureCommandSpec) { s.Binding.ActorKind = authorization.SubjectServiceAccount },
		func(s *identity.FeatureCommandSpec) {
			s.Binding.OperationID, s.Operation.OperationID = "identity.account.link-token", "identity.account.link-token"
		},
	} {
		invalid := spec
		edit(&invalid)
		if command, err := identity.NewFeatureOAuthReauthenticationCommand(invalid, input, bearer, proof); err == nil || command != (identity.Command{}) {
			t.Fatal("a foreign scope acquired the exact callback custody")
		}
	}
	if command, err := identity.NewFeatureOAuthReauthenticationCommand(spec, input, bearer, capability.Proof{}); err == nil || command != (identity.Command{}) {
		t.Fatal("the callback accepted a missing capability proof")
	}
	input.Destroy()
	if command, err := identity.NewFeatureOAuthReauthenticationCommand(spec, input, bearer, proof); err == nil || command != (identity.Command{}) {
		t.Fatal("the callback accepted destroyed code custody")
	}
}
