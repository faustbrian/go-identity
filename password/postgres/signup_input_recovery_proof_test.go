package passwordpostgres

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	auth "github.com/faustbrian/go-authentication/v2"
	identity "github.com/faustbrian/go-identity"
	password "github.com/faustbrian/go-identity/password"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
)

func signupRecoveryProofFixture(t testing.TB) (*SignupService, kernel.RequestKeyPreparationBinding, []byte, password.SignupRecoveryRequest) {
	t.Helper()
	r, flow, key, now := nativeSignupFlow(t)
	r.IdempotencyKey, _ = identity.NewIdempotencyKey(bytes.Repeat([]byte{'J'}, 32))
	id, _ := identity.NewCommandID()
	b := identity.CommandBinding{CommandID: id, TenantID: r.TenantID, ActorID: identity.ActorID(r.Caller.Request.Subject.ID), ActorKind: r.Caller.Request.Subject.Kind, AnonymousFlowID: string(r.PreAuthID), OperationID: "identity.password.signup", SchemaID: "password-signup", SchemaVersion: 1, PolicyID: "login", PolicyVersion: 3, CorrelationID: string(id)}
	k := kernel.RequestKeyPreparationBinding{Namespace: "signup", Scope: kernel.RequestKeyScope{TenantID: b.TenantID, ActorID: b.ActorID, ActorKind: b.ActorKind, Method: "POST", RouteID: b.OperationID}, Admission: kernel.RequestKeyAdmission{CommandID: id, FingerprintKeyVersion: 1}, Feature: kernel.FeatureRegistration{Contributor: kernel.ContributorDescriptor{Owner: "identity/password/postgres", ContractID: "identity.password", Version: 1}, Operation: passwordSignupOperation()}, PolicyVersion: 3, IntentDigest: [32]byte{1}}
	creation := b
	creation.AnonymousFlowID, creation.OperationID, creation.UserID, creation.SchemaID = "", "identity.user.create", "01K70ZJ34CWYGBDM2PWQX65QJ5", "signup-fields"
	selected := kernel.PasswordRegistrationIntent{Creation: identity.CreateUserCommand{Binding: creation, Status: identity.StatusActive, Attributes: []identity.AttributeUpdate{{Name: "name", Value: identity.AttributeValue{Kind: identity.AttributeString, Scalar: identity.AttributeScalar{Kind: identity.AttributeString, String: "original-default"}}}}}, Identifier: identity.Identifier{ID: "email", UserID: creation.UserID, Kind: identity.IdentifierEmail, CanonicalValue: "person@example.test", DisplayValue: "Person@EXAMPLE.TEST", Version: 1}, Credential: identity.CredentialRef{ID: "password", TenantID: b.TenantID, UserID: creation.UserID, Kind: identity.CredentialPassword, Owner: "identity/password", Version: 1}, ComparisonProfile: "email-v1"}
	profile := [32]byte{2}
	intent, err := (&Repository{}).signupRequestIntent(context.Background(), r, [32]byte{1}, profile, password.RegistrationPolicy{Enabled: true, MinimumBytes: 8, MaximumBytes: 128, RequireVerifiedEmail: true})
	if err != nil {
		t.Fatal(err)
	}
	keys, err := keyring.New(map[string][]byte{"old-input": bytes.Repeat([]byte{78}, 32), "new-input": bytes.Repeat([]byte{79}, 32)})
	if err != nil {
		t.Fatal(err)
	}
	crypto, err := envelope.NewService(keys)
	if err != nil {
		t.Fatal(err)
	}
	c := SignupConfig{PolicyID: "login", ActiveEnvelopeKeyID: "old-input", FlowKeys: []session.DigestKey{key}, Origins: []string{"https://other.test", r.Origin}, CallbackURLs: []string{"", r.CallbackURL}}
	c.RequestKeys.Namespace = k.Namespace
	c.RequestKeys.Policy.PolicyVersion = k.PolicyVersion
	s := &SignupService{repository: &Repository{}, crypto: crypto, profile: profile, config: func() SignupConfig { return c }}
	wire, err := s.repository.retainSignupInput(context.Background(), crypto, c.ActiveEnvelopeKeyID, k, profile, b, selected, flow, intent, now)
	if err != nil {
		t.Fatal(err)
	}
	recovery, err := password.NewSignupRecovery(signupQuery(b), r.PreAuthID)
	if err != nil {
		t.Fatal(err)
	}
	return s, k, wire, password.SignupRecoveryRequest{Recovery: recovery, Cookie: r.Cookie, Caller: r.Caller, Origin: r.Origin, Network: r.Network}
}

func TestSignupRecoveryProofRetainsOnlyHistoricalPossession(t *testing.T) {
	s, k, full, request := signupRecoveryProofFixture(t)
	ctx := context.Background()
	proof, err := s.sealSignupInputRecoveryProof(ctx, k, full)
	if err != nil || len(proof) == 0 || len(proof) > maximumSignupInputRecoveryProof {
		t.Fatal("original authenticated input did not produce bounded recovery custody", err)
	}
	clear(full)
	if err := s.verifySignupInputRecoveryProof(ctx, k, proof, request); err != nil {
		t.Fatal("original cookie could not prove historical possession without input or a flow repository", err)
	}
	aad, err := s.repository.signupInputRecoveryProofAAD(k, s.profile)
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := envelope.ParseEnvelope(proof)
	if err != nil {
		t.Fatal(err)
	}
	plain, err := s.crypto.Decrypt(ctx, envelope.DecryptRequest{Envelope: sealed, Context: aad})
	defer clear(plain)
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(plain, &fields); err != nil || len(fields) != 8 {
		t.Fatal("recovery custody exceeded the historical possession projection", err)
	}
	for _, name := range []string{"Schema", "OriginIndex", "CallbackIndex", "Nonce", "Remember", "IssuedAt", "ExpiresAt", "Cookie"} {
		if _, ok := fields[name]; !ok {
			t.Fatal("missing historical possession field", name)
		}
	}
	for _, excluded := range []string{"person@example.test", "Person@EXAMPLE.TEST", "original-default", "01K70ZJ34CWYGBDM2PWQX65QJ5", request.Cookie.Token(), request.Origin, "https://app.test/after", "AQEBAQEBAQEBAQEBAQEBAQ"} {
		if bytes.Contains(plain, []byte(excluded)) {
			t.Fatal("recovery projection retained excluded original input")
		}
	}
}

func TestSignupRecoveryProofRetainsOldCookieAndEnvelopeKeys(t *testing.T) {
	s, k, full, request := signupRecoveryProofFixture(t)
	ctx := context.Background()
	proof, err := s.sealSignupInputRecoveryProof(ctx, k, full)
	if err != nil {
		t.Fatal(err)
	}
	rotated := *s
	c := s.config()
	newKey, _ := session.NewDigestKey(2, bytes.Repeat([]byte{85}, 32))
	c.ActiveEnvelopeKeyID = "new-input"
	c.FlowKeys = []session.DigestKey{newKey, c.FlowKeys[0]}
	rotated.config = func() SignupConfig { return c }
	if err := rotated.verifySignupInputRecoveryProof(ctx, k, proof, request); err != nil {
		t.Fatal("active-key rotation stranded the original cookie or envelope", err)
	}
	newProof, err := rotated.sealSignupInputRecoveryProof(ctx, k, full)
	if err != nil || rotated.verifySignupInputRecoveryProof(ctx, k, newProof, request) != nil {
		t.Fatal("new envelope could not retain the old cookie-key version", err)
	}
	c.FlowKeys = []session.DigestKey{newKey}
	if rotated.verifySignupInputRecoveryProof(ctx, k, proof, request) == nil {
		t.Fatal("retired original cookie key did not fail closed")
	}
	wrongMaterial, _ := session.NewDigestKey(1, bytes.Repeat([]byte{86}, 32))
	c.FlowKeys = []session.DigestKey{newKey, wrongMaterial}
	if rotated.verifySignupInputRecoveryProof(ctx, k, proof, request) == nil {
		t.Fatal("matching key version with different material proved possession")
	}
	newKeysOnly, _ := keyring.New(map[string][]byte{"new-input": bytes.Repeat([]byte{79}, 32)})
	rotated.crypto, _ = envelope.NewService(newKeysOnly)
	c.FlowKeys = s.config().FlowKeys
	if rotated.verifySignupInputRecoveryProof(ctx, k, proof, request) == nil {
		t.Fatal("retired original envelope key did not fail closed")
	}
}

func TestSignupRecoveryProofRejectsForeignRequestAndPurpose(t *testing.T) {
	s, k, full, request := signupRecoveryProofFixture(t)
	ctx := context.Background()
	proof, err := s.sealSignupInputRecoveryProof(ctx, k, full)
	if err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(*password.SignupRecoveryRequest){
		"cookie": func(r *password.SignupRecoveryRequest) {
			r.Cookie = auth.NewBearerCredential(base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{99}, 32)))
		},
		"origin": func(r *password.SignupRecoveryRequest) { r.Origin = "https://other.test" },
		"flow": func(r *password.SignupRecoveryRequest) {
			q, _, _ := r.Recovery.Bindings()
			q.AnonymousFlowID = "AgICAgICAgICAgICAgICAg"
			r.Recovery, _ = password.NewSignupRecovery(q, identity.PreAuthTransactionID(q.AnonymousFlowID))
		},
		"command": func(r *password.SignupRecoveryRequest) {
			q, flow, _ := r.Recovery.Bindings()
			q.CommandID, _ = identity.NewCommandID()
			r.Recovery, _ = password.NewSignupRecovery(q, flow)
		},
		"actor": func(r *password.SignupRecoveryRequest) { r.Caller.Request.Subject.ID = "other" },
	} {
		t.Run(name, func(t *testing.T) {
			changed := request
			mutate(&changed)
			if s.verifySignupInputRecoveryProof(ctx, k, proof, changed) == nil {
				t.Fatal("foreign possession request admitted")
			}
		})
	}
	if s.verifySignupInputRecoveryProof(ctx, k, full, request) == nil {
		t.Fatal("full original input acquired separate recovery-proof purpose")
	}
	if _, _, _, _, err := s.repository.recoverSignupInput(ctx, s.crypto, k, s.profile, proof); err == nil {
		t.Fatal("recovery proof acquired prepared-input purpose")
	}
	changed := k
	changed.IntentDigest[0]++
	if s.verifySignupInputRecoveryProof(ctx, changed, proof, request) == nil {
		t.Fatal("different original preparation binding admitted")
	}
	foreign := *s
	foreign.profile[0]++
	if foreign.verifySignupInputRecoveryProof(ctx, k, proof, request) == nil {
		t.Fatal("different frozen deployment profile admitted")
	}
	proof[len(proof)-1] ^= 1
	if s.verifySignupInputRecoveryProof(ctx, k, proof, request) == nil {
		t.Fatal("tampered recovery ciphertext admitted")
	}
}

func TestSignupRecoveryProofRejectsNoncanonicalHistoricalProjection(t *testing.T) {
	s, k, full, request := signupRecoveryProofFixture(t)
	ctx := context.Background()
	proof, err := s.sealSignupInputRecoveryProof(ctx, k, full)
	if err != nil {
		t.Fatal(err)
	}
	aad, _ := s.repository.signupInputRecoveryProofAAD(k, s.profile)
	sealed, _ := envelope.ParseEnvelope(proof)
	plain, err := s.crypto.Decrypt(ctx, envelope.DecryptRequest{Envelope: sealed, Context: aad})
	defer clear(plain)
	if err != nil {
		t.Fatal(err)
	}
	for _, change := range []func([]byte) []byte{
		func(p []byte) []byte { return append(bytes.Clone(p), '\n') },
		func(p []byte) []byte { return bytes.Replace(p, []byte(`"Schema":1`), []byte(`"Schema":2`), 1) },
		func(p []byte) []byte {
			return bytes.Replace(p, []byte(`"OriginIndex":1`), []byte(`"OriginIndex":32`), 1)
		},
		func(p []byte) []byte {
			return bytes.Replace(p, []byte(`"CallbackIndex":1`), []byte(`"CallbackIndex":32`), 1)
		},
		func(p []byte) []byte { return append([]byte(`{"Unknown":1,`), p[1:]...) },
		func(p []byte) []byte {
			return bytes.Replace(p, []byte(`"Schema":1`), []byte(`"Schema":1,"Schema":1`), 1)
		},
		func([]byte) []byte { return []byte(strings.Repeat(" ", maximumSignupInputRecoveryProof)) },
	} {
		modified := change(plain)
		sealed, err := s.crypto.Encrypt(ctx, envelope.EncryptRequest{Plaintext: modified, KeyReference: s.config().ActiveEnvelopeKeyID, Context: aad})
		clear(modified)
		if err != nil {
			t.Fatal(err)
		}
		wire, err := sealed.MarshalBinary()
		if err != nil {
			t.Fatal(err)
		}
		if s.verifySignupInputRecoveryProof(ctx, k, wire, request) == nil {
			t.Fatal("authenticated noncanonical or out-of-bounds historical projection admitted")
		}
	}
	for _, wire := range [][]byte{nil, {}, bytes.Repeat([]byte{1}, maximumSignupInputRecoveryProof+1)} {
		if s.verifySignupInputRecoveryProof(ctx, k, wire, request) == nil {
			t.Fatal("unbounded or absent proof admitted")
		}
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if s.verifySignupInputRecoveryProof(cancelled, k, proof, request) != context.Canceled {
		t.Fatal("cancelled proof verification lost cancellation")
	}
	if _, err := s.sealSignupInputRecoveryProof(cancelled, k, full); err != context.Canceled {
		t.Fatal("cancelled proof creation lost cancellation")
	}
}

func TestSignupRecoveryProofRejectsMissingCustody(t *testing.T) {
	s, k, full, request := signupRecoveryProofFixture(t)
	ctx := context.Background()
	for _, missing := range []*SignupService{nil, {}, {repository: s.repository, crypto: s.crypto, profile: s.profile}} {
		if _, err := missing.sealSignupInputRecoveryProof(ctx, k, full); err == nil {
			t.Fatal("missing native composition produced proof")
		}
		if missing.verifySignupInputRecoveryProof(ctx, k, full, request) == nil {
			t.Fatal("missing native composition verified proof")
		}
	}
	if _, err := s.sealSignupInputRecoveryProof(nil, k, full); err == nil {
		t.Fatal("nil context produced proof")
	}
	if s.verifySignupInputRecoveryProof(nil, k, full, request) == nil {
		t.Fatal("nil context verified proof")
	}
	for _, source := range [][]byte{nil, bytes.Repeat([]byte{1}, maximumSignupInput+1), bytes.Clone(full)} {
		if len(source) == len(full) {
			source[len(source)-1] ^= 1
		}
		if proof, err := s.sealSignupInputRecoveryProof(ctx, k, source); err == nil || len(proof) != 0 {
			t.Fatal("absent, oversized or unauthenticated original input produced proof")
		}
	}
}
