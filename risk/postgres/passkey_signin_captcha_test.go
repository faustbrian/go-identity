package postgres

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	identitypostgres "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/risk"
	webauthn "github.com/faustbrian/go-webauthn"
)

func TestPasskeySigninCaptchaCodecConservesCompletePreparedCustody(t *testing.T) {
	use, _, _, spec := captchaUseCommandFixture(t, captchaFlowFixture(), time.Date(2026, 10, 6, 12, 0, 0, 2001, time.UTC))
	p := risk.PreparedPasskeySigninCaptchaBridge{Use: use.Prepared(), FinalBinding: spec.Binding,
		CeremonyID: "ceremony", RPID: "example.com", Origin: "https://example.com", UserID: "user",
		RPVersion: 1, CeremonyVersion: 2, BeforeVersion: 3, AfterVersion: 4,
		CeremonyExpiresAt: use.Prepared().ExpiresAt, ResponseDigest: [32]byte{1}, AssertionDigest: [32]byte{2}, CommandDigest: [32]byte{3}, Signature: [32]byte{4}}
	p.Context.CommandID, p.Context.TenantID, p.Context.AnonymousFlowID, p.Context.ActorID, p.Context.CorrelationID = spec.Binding.CommandID, spec.Binding.TenantID, "original-flow", "service", "verify-correlation"
	p.CeremonyContext = p.Context
	p.CeremonyContext.CommandID, p.CeremonyContext.CorrelationID = "AwMDAwMDAwMDAwMDAwMDAw", "creation-correlation"
	wire, err := encodePasskeySigninCaptchaBridge(p)
	if err != nil || len(wire) > 8192 {
		t.Fatal("bounded original custody cannot encode", err)
	}
	decoded, err := decodePasskeySigninCaptchaBridge(wire)
	if err != nil || !reflect.DeepEqual(decoded, p) {
		t.Fatal("codec changed signed original or transition projection", err)
	}
	// This codec fixture is deliberately not a signed bridge. Parsing must not
	// manufacture authenticity merely because complete typed fields survive.
	command, err := identity.NewFeatureCommand(spec)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := restorePasskeySigninCaptchaUse(command, nil, 3); !errors.Is(err, risk.ErrInvalidEvidenceExecution) {
		t.Fatal("unsigned codec fixture acquired native CAPTCHA authority", err)
	}
	for _, malformed := range [][]byte{nil, wire[:1], wire[:len(wire)-1], append(bytes.Clone(wire), 0), bytes.Repeat([]byte{1}, 8193)} {
		if _, err := decodePasskeySigninCaptchaBridge(malformed); !errors.Is(err, risk.ErrInvalidEvidenceExecution) {
			t.Fatal("malformed or overlong bridge encoding accepted", err)
		}
	}
	p.Use.Original.Binding.Replay.Keys = make([]risk.CaptchaReplayDigest, 17)
	if _, err := encodePasskeySigninCaptchaBridge(p); !errors.Is(err, risk.ErrInvalidEvidenceExecution) {
		t.Fatal("unbounded original aliases encoded", err)
	}
}

func TestPasskeySigninCaptchaMappingRejectsAbsentBridge(t *testing.T) {
	for _, command := range []identity.Command{{}, protectedCommand(t, "tenant")} {
		mapped, plan, err := MapCaptchaUsePasskeySignin(risk.PasskeySigninCaptchaBridge{}, command)
		if !errors.Is(err, risk.ErrInvalidEvidenceExecution) || mapped != (identity.Command{}) || plan != (identitypostgres.CaptchaEvidencePlan{}) {
			t.Fatal("missing bridge or unrelated command mapped", err)
		}
	}
}

func TestPasskeySigninCaptchaNativeMappingPreservesVerifiedUserAndOriginalScope(t *testing.T) {
	bridge, original, key, cfg, now := passkeySigninCaptchaNativeFixture(t)
	mapped, plan, err := MapCaptchaUsePasskeySignin(bridge, original)
	if err != nil {
		t.Fatal("original anonymous CAPTCHA cannot accompany verified passkey command", err)
	}
	spec, _ := original.Feature()
	got, _ := mapped.Feature()
	if got.Binding != spec.Binding || got.Operation != spec.Operation || len(got.Fields) != len(spec.Fields)+1 ||
		plan != passkeySigninCaptchaUsePlan(bridge.Prepared().Use) || plan.PasskeySigninAnonymousFlow != "anonymous-flow" {
		t.Fatal("mapping changed final user binding, native intent or original plan")
	}
	for _, field := range spec.Fields {
		found := false
		for _, retained := range got.Fields {
			if reflect.DeepEqual(field, retained) {
				found = true
			}
		}
		if !found {
			t.Fatal("mapping changed an existing native field")
		}
	}
	claim, err := restoreCaptchaUseCommand(mapped, []risk.EvidenceKey{key}, 3)
	if err != nil || !reflect.DeepEqual(claim.Prepared(), bridge.Prepared().Use) {
		t.Fatal("native restoration changed original signed CAPTCHA use", err)
	}
	custody, err := risk.NewCaptchaEvidenceCustody(cfg)
	if err != nil {
		t.Fatal(err)
	}
	r, err := NewRepository(Config{Schema: "risk_store", PolicyVersion: 3, EvidenceKeys: []risk.EvidenceKey{key}, EnvelopeKeys: map[string][]byte{"wrapping_v1": wrappingKey(1)}, CurrentEnvelopeKey: "wrapping_v1", CaptchaCustody: []risk.CaptchaEvidenceCustody{custody}})
	if err != nil || r.ValidateCaptchaUseCommand(mapped, plan) != nil || r.validatePasskeySigninCaptchaCurrentCommand(mapped, now) != nil {
		t.Fatal("selected native repository rejected exact original bridge", err)
	}
	for _, expired := range []time.Time{bridge.Prepared().Use.ExpiresAt, bridge.Prepared().CeremonyExpiresAt} {
		if r.validatePasskeySigninCaptchaCurrentCommand(mapped, expired) == nil {
			t.Fatal("primary-time check renewed original evidence or ceremony deadline")
		}
	}
	binding := identitypostgres.CaptchaUseReservationBinding{Command: got.Binding, Plan: plan, Fingerprint: [32]byte{7}, Generation: 1}
	args, err := reservedCaptchaUseArgs(binding, 1)
	if err != nil || args[4] != "" || args[5] != plan.PasskeySigninAnonymousFlow || args[8] == nil {
		t.Fatal("reserve/finalize/release/recovery args looked up final user instead of original anonymous issuance", err)
	}
	if claim.Prepared().ConsumerActor == string(got.Binding.ActorID) || got.Binding.ActorID != "user" || got.Binding.AnonymousFlowID != "" {
		t.Fatal("original service attribution was replaced by the final human actor")
	}
	changedPlan := plan
	changedPlan.PasskeySigninAnonymousFlow = "other"
	if r.ValidateCaptchaUseCommand(mapped, changedPlan) == nil {
		t.Fatal("foreign retained original flow accepted")
	}
	for _, scenario := range []string{"extra-native-field", "captcha-sibling", "bridge-corruption", "missing-bridge", "original-actor"} {
		t.Run(scenario, func(t *testing.T) {
			changed, _ := mapped.Feature()
			switch scenario {
			case "extra-native-field":
				changed.Fields = append(changed.Fields, textField("passkey.extra", "changed"))
			case "captcha-sibling":
				changed.Fields = append(changed.Fields, textField("captcha.foreign", "changed"))
			case "bridge-corruption":
				for idx := range changed.Fields {
					if changed.Fields[idx].Name == passkeySigninCaptchaField {
						changed.Fields[idx].Value.Bytes[len(changed.Fields[idx].Value.Bytes)-1] ^= 1
					}
				}
			case "missing-bridge":
				changed = spec
			case "original-actor":
				changed.Binding.ActorID, changed.Binding.ActorKind = "signin-service", authorization.SubjectServiceAccount
			}
			command, err := identity.NewFeatureCommand(changed)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := restoreCaptchaUseCommand(command, []risk.EvidenceKey{key}, 3); !errors.Is(err, risk.ErrInvalidEvidenceExecution) {
				t.Fatal("changed native command acquired bridge authority", err)
			}
		})
	}
	if mappedAgain, _, err := MapCaptchaUsePasskeySignin(bridge, mapped); !errors.Is(err, risk.ErrInvalidEvidenceExecution) || mappedAgain != (identity.Command{}) {
		t.Fatal("bridge could be appended twice", err)
	}
}

// Only the protocol store is substituted: the real WebAuthn verifier emits the
// opaque assertion transition. No database or successful authentication is
// claimed by this fixture.
func passkeySigninCaptchaNativeFixture(t *testing.T) (risk.PasskeySigninCaptchaBridge, identity.Command, risk.EvidenceKey, risk.CaptchaEvidenceIssuerConfig, time.Time) {
	t.Helper()
	now := time.Date(2026, 10, 6, 12, 0, 0, 0, time.UTC)
	store := &passkeySigninCaptchaVerifierStore{now: now}
	challengeKey, err := webauthn.NewChallengeDigestKey(bytes.Repeat([]byte{11}, 32))
	if err != nil {
		t.Fatal(err)
	}
	service, err := webauthn.NewDiscoverable(webauthn.Config{TenantID: "tenant", RelyingParty: webauthn.RelyingParty{ID: "example.com", Name: "Example", Origins: []string{"https://example.com"}, Version: 1}, Algorithms: []webauthn.Algorithm{webauthn.EdDSA}, ChallengeKey: challengeKey, MaximumDuration: time.Second}, webauthn.Dependencies{Store: store})
	if err != nil {
		t.Fatal(err)
	}
	creation := webauthn.CeremonyContext{CommandID: "AgICAgICAgICAgICAgICAg", TenantID: "tenant", AnonymousFlowID: "anonymous-flow", ActorID: "signin-service", CorrelationID: "creation"}
	options, err := service.BeginDiscoverableAssertion(t.Context(), webauthn.BeginDiscoverableAssertionRequest{Context: creation, Origin: "https://example.com"})
	if err != nil {
		t.Fatal(err)
	}
	var challenge string
	if err := options.TransferJSON(t.Context(), func(_ context.Context, wire []byte) error {
		var value struct{ PublicKey struct{ Challenge string } }
		if err := json.Unmarshal(wire, &value); err != nil {
			return err
		}
		challenge = value.PublicKey.Challenge
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	private := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{12}, ed25519.SeedSize))
	public := private.Public().(ed25519.PublicKey)
	store.credential = webauthn.Credential{TenantID: "tenant", UserID: "user", RPID: "example.com", ID: []byte("credential"), UserHandle: bytes.Repeat([]byte{13}, 32), PublicKey: append([]byte{0xa4, 1, 1, 3, 0x27, 0x20, 6, 0x21, 0x58, 32}, public...), Algorithm: -8, Version: 1}
	client, err := json.Marshal(struct{ Type, Challenge, Origin string }{Type: "webauthn.get", Challenge: challenge, Origin: "https://example.com"})
	if err != nil {
		t.Fatal(err)
	}
	rpDigest, clientDigest := sha256.Sum256([]byte("example.com")), sha256.Sum256(client)
	authData := append(bytes.Clone(rpDigest[:]), 0x05, 0, 0, 0, 1)
	signature := ed25519.Sign(private, append(bytes.Clone(authData), clientDigest[:]...))
	response, err := json.Marshal(map[string]any{"id": base64.RawURLEncoding.EncodeToString(store.credential.ID), "rawId": base64.RawURLEncoding.EncodeToString(store.credential.ID), "type": "public-key", "response": map[string]any{"clientDataJSON": base64.RawURLEncoding.EncodeToString(client), "authenticatorData": base64.RawURLEncoding.EncodeToString(authData), "signature": base64.RawURLEncoding.EncodeToString(signature), "userHandle": base64.RawURLEncoding.EncodeToString(store.credential.UserHandle)}})
	if err != nil {
		t.Fatal(err)
	}
	verify := creation
	verify.CommandID, verify.CorrelationID = "AwMDAwMDAwMDAwMDAwMDAw", "verification"
	_, _ = service.VerifyDiscoverableAssertion(t.Context(), webauthn.VerifyDiscoverableAssertionRequest{Context: verify, CeremonyID: store.ceremony.ID, Origin: "https://example.com", Response: response, ExpectedVersion: 1})
	mutation, err := store.assertion.Mutation()
	if err != nil {
		t.Fatal("real protocol verifier did not produce transition", err)
	}
	input := captchaFlowFixture()
	input.Operation, input.ChallengeID, input.RequestFingerprint = "identity.passkey.signin-verify", store.ceremony.ID, base64.RawURLEncoding.EncodeToString(mutation.ResponseDigest[:])
	_, key, cfg := captchaConfiguredFixture(t, input, now)
	policy, err := protectedConfig(t).CommandCounters.Policy.WithPasskeySigninCaptcha()
	if err != nil {
		t.Fatal(err)
	}
	replayKey, err := risk.NewCaptchaReplayKey(1, bytes.Repeat([]byte{0x21}, 32))
	if err != nil {
		t.Fatal(err)
	}
	cfg.Replay, err = risk.NewCaptchaReplayPolicy(risk.CaptchaReplayPolicyConfig{Policy: policy, Provider: "turnstile", Site: "fixture-site", APIProfile: "siteverify/v0", ConfigurationVersion: "fixture-v1", MaxTokenBytes: 8192, Keys: []risk.CaptchaReplayKey{replayKey}})
	if err != nil {
		t.Fatal(err)
	}
	capture := &captchaCapture{}
	cfg.Executor, cfg.Clock = capture, func() time.Time { return now }
	issuer, err := risk.NewCaptchaEvidenceIssuer(cfg)
	if err != nil {
		t.Fatal(err)
	}
	flow, err := risk.NewFlowContext(input)
	if err != nil {
		t.Fatal(err)
	}
	token := []byte("synthetic-provider-token")
	intent, err := issuer.Prepare(risk.CaptchaEvidenceRequest{CommandID: "AQEBAQEBAQEBAQEBAQEBAQ", Flow: flow}, token)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := issuer.Issue(t.Context(), intent, token); err != nil {
		t.Fatal(err)
	}
	record, err := capture.issue.Materialize(now)
	if err != nil {
		t.Fatal(err)
	}
	now = now.Add(2 * time.Microsecond)
	use, err := issuer.PrecheckUse(t.Context(), capture.issue, risk.CaptchaEvidenceUseRequest{CommandID: string(verify.CommandID), Actor: string(verify.ActorID), Flow: flow, Reference: record.Reference}, record)
	if err != nil {
		t.Fatal(err)
	}
	wire, err := json.Marshal(mutation)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(wire)
	op := identity.FeatureOperation{Owner: "passkey", OperationID: "identity.passkey.signin-verify", SchemaID: "identity.passkey.signin-verify.native-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired, SubjectRequirement: identity.FeatureSubjectUser}
	binding := identity.CommandBinding{CommandID: verify.CommandID, TenantID: verify.TenantID, UserID: "user", ActorID: "user", ActorKind: authorization.SubjectUser, OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: 1, RecordID: string(verify.CommandID), PolicyID: "signin", PolicyVersion: 1, CorrelationID: verify.CorrelationID}
	command, err := identity.NewFeatureCommand(identity.FeatureCommandSpec{Binding: binding, Operation: op, Fields: []identity.FeatureField{{Name: "webauthn.assertion.intent", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: digest[:]}}}})
	if err != nil {
		t.Fatal(err)
	}
	custody, err := risk.NewCaptchaEvidenceCustody(cfg)
	if err != nil {
		t.Fatal(err)
	}
	bridge, err := custody.BindPasskeySigninCaptcha(use, flow, command, store.assertion)
	if err != nil {
		t.Fatal("native fixture could not bind verified transition", err)
	}
	return bridge, command, key, cfg, now
}

type passkeySigninCaptchaVerifierStore struct {
	now        time.Time
	ceremony   webauthn.CeremonyRecord
	credential webauthn.Credential
	assertion  webauthn.AssertionTransition
}

func (s *passkeySigninCaptchaVerifierStore) CreateCeremony(ctx context.Context, input webauthn.CeremonyCreation) (webauthn.CeremonyRecord, webauthn.Challenge, identity.CommitOutcome, error) {
	record, challenge, err := input.Generate(ctx, s.now)
	s.ceremony = record
	return record, challenge, identity.CommitOutcomeCommitted, err
}
func (s *passkeySigninCaptchaVerifierStore) LoadCeremony(context.Context, webauthn.Lookup) (webauthn.CeremonyRecord, error) {
	return s.ceremony, nil
}
func (s *passkeySigninCaptchaVerifierStore) LoadCredential(context.Context, webauthn.Lookup, []byte) (webauthn.Credential, error) {
	return webauthn.Credential{}, webauthn.Denied{}
}
func (s *passkeySigninCaptchaVerifierStore) LoadDiscoverableCredential(context.Context, webauthn.Lookup, []byte, []byte) (webauthn.Credential, error) {
	return s.credential, nil
}
func (s *passkeySigninCaptchaVerifierStore) FinalizeRegistration(context.Context, webauthn.RegistrationTransition) (webauthn.Credential, identity.CommitOutcome, error) {
	return webauthn.Credential{}, identity.CommitOutcomeNotCommitted, webauthn.Denied{}
}
func (s *passkeySigninCaptchaVerifierStore) FinalizeAssertion(_ context.Context, input webauthn.AssertionTransition) (webauthn.Credential, identity.CommitOutcome, error) {
	s.assertion = input
	return webauthn.Credential{}, identity.CommitOutcomeNotCommitted, nil
}
func (s *passkeySigninCaptchaVerifierStore) Recover(context.Context, webauthn.RecoveryRequest) (identity.CommitOutcome, error) {
	return identity.CommitOutcomeNotCommitted, nil
}

func FuzzPasskeySigninCaptchaClosedCodec(f *testing.F) {
	f.Add([]byte{})
	f.Add([]byte{1})
	f.Add([]byte(strings.Repeat("x", 8193)))
	f.Fuzz(func(t *testing.T, data []byte) {
		p, err := decodePasskeySigninCaptchaBridge(data)
		if err != nil {
			return
		}
		encoded, err := encodePasskeySigninCaptchaBridge(p)
		if err != nil || !bytes.Equal(data, encoded) {
			t.Fatal("accepted bridge bytes were not bounded and canonical", err)
		}
	})
}
