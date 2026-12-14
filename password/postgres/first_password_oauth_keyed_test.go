package passwordpostgres

import (
	"bytes"
	"context"
	"encoding/base64"
	"reflect"
	"testing"
	"time"

	bearer "github.com/faustbrian/go-authentication/v2"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	password "github.com/faustbrian/go-identity/password"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	primitive "github.com/faustbrian/go-password/v2"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
)

func TestKeyedOAuthFirstPasswordImplementsPublicPort(t *testing.T) {
	var _ password.KeyedOAuthFirstPasswordService = (*KeyedOAuthFirstPasswordService)(nil)
	var _ func(context.Context, password.KeyedOAuthFirstPasswordRequest) (password.OAuthFirstPasswordResult, error) = (*KeyedOAuthFirstPasswordService)(nil).Set
	var _ func(context.Context, identity.RecoveryQuery, authorization.DecisionContext) (password.OAuthFirstPasswordResult, error) = (*KeyedOAuthFirstPasswordService)(nil).Recover
	_, original := keyedOAuthFirstPasswordFixture(t)
	var portable password.KeyedOAuthFirstPasswordRequest = original
	var retained KeyedOAuthFirstPasswordRequest = portable
	if retained.TenantID != original.TenantID || retained.UserID != original.UserID || retained.Session.Token() != original.Session.Token() || !reflect.DeepEqual(retained.Proof, original.Proof) || !reflect.DeepEqual(retained.Caller, original.Caller) || retained.Origin != original.Origin || retained.Network != original.Network {
		t.Fatal("portable adoption changed original native request custody")
	}
	retained.Password.Destroy()
	if original.Password.Len() != 0 {
		t.Fatal("portable adoption copied original password ownership")
	}
	if _, err := original.CSRFToken.Reveal(); err != nil {
		t.Fatal("portable adoption consumed original synchronizer custody")
	}
	if _, err := retained.CSRFToken.Reveal(); err == nil {
		t.Fatal("portable adoption copied original synchronizer ownership")
	}
	var metadata password.OAuthFirstPasswordResult = OAuthFirstPasswordResult{CommandID: "original-command", Outcome: identity.CommitOutcomeUnknown}
	var originalMetadata OAuthFirstPasswordResult = metadata
	if originalMetadata.CommandID != "original-command" || originalMetadata.Outcome != identity.CommitOutcomeUnknown || originalMetadata.CredentialVersion != 0 {
		t.Fatal("portable adoption changed original native durability metadata")
	}
}

func keyedOAuthFirstPasswordFixture(t *testing.T) (*KeyedOAuthFirstPasswordService, KeyedOAuthFirstPasswordRequest) {
	t.Helper()
	spec, _, hash, _ := firstPasswordMaterialFixture(t)
	spec = firstPasswordOAuthMaterialSpec(spec)
	command := firstPasswordOAuthMaterialCommand(t, spec, hash)
	_, cookie, proof, _ := command.OAuthFirstPasswordCustody()
	proof.Proof.ID = "AQEBAQEBAQEBAQEBAQEBAQ"
	csrf, _ := session.ParseCSRFToken(base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{93}, 32)))
	secret, _ := primitive.NewSecret([]byte(" original OAuth first password "))
	t.Cleanup(secret.Destroy)
	key, _ := identity.NewIdempotencyKey([]byte("original-oauth-first-password"))
	c := KeyedOAuthFirstPasswordConfig{keys: KeyedFirstPasswordConfig{RequestKeys: kernel.RequestKeyConfig{Namespace: "oauth-first-password", Policy: kernel.CommandQueryPolicy{PolicyVersion: 3}}, ActiveEnvelopeKeyID: "correlation", intentKey: func() [32]byte { return [32]byte{91} }}}
	native := &oauthFirstPasswordService{c: OAuthFirstPasswordConfig{CredentialID: "password", PolicyID: "first-password", Origin: "https://identity.test", MaximumAge: time.Minute, Screening: password.HashPreparationConfig{MinimumBytes: 8, MaximumBytes: 128}}}
	native.c.Session.Profile.Audience = "identity-platform"
	keys, _ := keyring.New(map[string][]byte{"correlation": bytes.Repeat([]byte{92}, 32)})
	crypto, _ := envelope.NewService(keys)
	s := &KeyedOAuthFirstPasswordService{native: &OAuthFirstPasswordService{read: func() *oauthFirstPasswordService { return native }}, crypto: crypto, config: func() KeyedOAuthFirstPasswordConfig { return c }, profile: [32]byte{94}}
	caller := authorization.DecisionContext{PolicyRevision: 7, CorrelationID: "first-password", Request: authorization.Request{Tenant: "tenant", Subject: authorization.Subject{Kind: authorization.SubjectUser, ID: "user"}, Action: "identity.password.set", Resource: authorization.Resource{Type: "identity.user", ID: "user"}}}
	return s, KeyedOAuthFirstPasswordRequest{TenantID: "tenant", UserID: "user", Session: cookie, CSRFToken: csrf, Proof: proof, Password: secret, Caller: caller, Origin: native.c.Origin, Network: "127.0.0.1", IdempotencyKey: key}
}

func TestKeyedOAuthFirstPasswordBindsExactIntentWithoutRenewingExpiredProof(t *testing.T) {
	s, r := keyedOAuthFirstPasswordFixture(t)
	original, err := s.requestIntent(t.Context(), r)
	if err != nil {
		t.Fatal(err)
	}
	want, _ := original.Fields()
	for name, change := range map[string]func(*KeyedOAuthFirstPasswordService, *KeyedOAuthFirstPasswordRequest){
		"password": func(_ *KeyedOAuthFirstPasswordService, r *KeyedOAuthFirstPasswordRequest) {
			r.Password, _ = primitive.NewSecret([]byte(" another OAuth first password "))
			t.Cleanup(r.Password.Destroy)
		},
		"cookie": func(_ *KeyedOAuthFirstPasswordService, r *KeyedOAuthFirstPasswordRequest) {
			r.Session = bearer.NewBearerCredential(base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{95}, 32)))
		},
		"CSRF": func(_ *KeyedOAuthFirstPasswordService, r *KeyedOAuthFirstPasswordRequest) {
			r.CSRFToken, _ = session.ParseCSRFToken(base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{96}, 32)))
		},
		"proof ID": func(_ *KeyedOAuthFirstPasswordService, r *KeyedOAuthFirstPasswordRequest) {
			r.Proof.Proof.ID = "AgICAgICAgICAgICAgICAg"
		},
		"session version": func(_ *KeyedOAuthFirstPasswordService, r *KeyedOAuthFirstPasswordRequest) { r.Proof.SessionVersion-- },
		"original instant": func(_ *KeyedOAuthFirstPasswordService, r *KeyedOAuthFirstPasswordRequest) {
			r.Proof.Proof.IssuedAt = r.Proof.Proof.IssuedAt.Add(time.Nanosecond)
		},
		"network": func(_ *KeyedOAuthFirstPasswordService, r *KeyedOAuthFirstPasswordRequest) { r.Network = "127.0.0.2" },
		"profile": func(s *KeyedOAuthFirstPasswordService, _ *KeyedOAuthFirstPasswordRequest) { s.profile[0]++ },
	} {
		t.Run(name, func(t *testing.T) {
			candidate, request := *s, r
			change(&candidate, &request)
			changed, err := candidate.requestIntent(t.Context(), request)
			got, _ := changed.Fields()
			if err != nil || reflect.DeepEqual(want, got) {
				t.Fatal("changed custody aliased original intent", err)
			}
		})
	}
	again, err := s.requestIntent(t.Context(), r)
	got, _ := again.Fields()
	if err != nil || !reflect.DeepEqual(want, got) {
		t.Fatal("exact historical retry required fresh proof", err)
	}
	for _, field := range want {
		if field.Value.Text == r.Session.Token() || bytes.Contains(field.Value.Bytes, []byte("original OAuth first password")) {
			t.Fatal("request intent disclosed secrets")
		}
	}
}

func TestKeyedOAuthFirstPasswordCorrelationRejectsForeignMapping(t *testing.T) {
	s, r := keyedOAuthFirstPasswordFixture(t)
	p := &keyedOAuthFirstPasswordPhase{oauthFirstPasswordPhase: &oauthFirstPasswordPhase{service: s.native.read()}, service: s}
	op := kernel.OAuthFirstPasswordRegistration().Operation
	k := kernel.RequestKeyPreparationBinding{Namespace: s.config().keys.RequestKeys.Namespace, Scope: kernel.RequestKeyScope{TenantID: r.TenantID, ActorID: identity.ActorID(r.UserID), ActorKind: authorization.SubjectUser, Method: "POST", RouteID: op.OperationID}, Admission: kernel.RequestKeyAdmission{CommandID: "AwMDAwMDAwMDAwMDAwMDAw", FingerprintKeyVersion: 1}, Feature: kernel.OAuthFirstPasswordRegistration(), PolicyVersion: 3, IntentDigest: [32]byte{97}}
	b := identity.CommandBinding{CommandID: k.Admission.CommandID, TenantID: r.TenantID, UserID: r.UserID, ActorID: identity.ActorID(r.UserID), ActorKind: authorization.SubjectUser, RecordID: "password", OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: op.SchemaVersion, PolicyID: "first-password", PolicyVersion: 7, CorrelationID: string(k.Admission.CommandID)}
	wire, err := p.sealInput(t.Context(), k, keyedOAuthFirstPasswordInput{Schema: 1, Binding: b, ProofID: r.Proof.Proof.ID})
	if err != nil {
		t.Fatal(err)
	}
	defer clear(wire)
	for _, change := range []func(*kernel.RequestKeyPreparationBinding){
		func(k *kernel.RequestKeyPreparationBinding) { k.Feature = kernel.FirstPasswordRegistration() },
		func(k *kernel.RequestKeyPreparationBinding) { k.Admission.CommandID = "BAQEBAQEBAQEBAQEBAQEBAQ" },
		func(k *kernel.RequestKeyPreparationBinding) { k.IntentDigest[0]++ },
		func(k *kernel.RequestKeyPreparationBinding) { k.PolicyVersion++ },
		func(k *kernel.RequestKeyPreparationBinding) { k.Scope.ActorID = "foreign" },
	} {
		candidate := k
		change(&candidate)
		if got, err := p.RestoreRequestKey(t.Context(), candidate, wire); err == nil || got != (identity.CommandBinding{}) {
			t.Fatal("foreign mapping disclosed original correlation")
		}
	}
	if got, err := p.RestoreRequestKey(t.Context(), k, wire); err != nil || got != b {
		t.Fatal("original correlation failed to restore", err)
	}
}
