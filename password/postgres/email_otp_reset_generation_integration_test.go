//go:build integration

package passwordpostgres

import (
	"bytes"
	"context"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"

	bearer "github.com/faustbrian/go-authentication/v2"
	auth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	password "github.com/faustbrian/go-identity/password"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/risk"
	primitive "github.com/faustbrian/go-password/v2"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
)

// This focused boundary uses the actual signed selected scope and native hash
// owner; the separate Reference test owns durable issuance and atomic effects.
func emailOTPResetGenerationFixture(t *testing.T) (*resetCompletionPhase, risk.AuthenticationAdmission, *int) {
	t.Helper()
	ctx := context.Background()
	spec, previous, _, hashPolicy := replacementFixture(t)
	op := identity.OTPPasswordResetOperation()
	spec.Operation = op
	spec.Binding.OperationID, spec.Binding.SchemaID, spec.Binding.SchemaVersion = op.OperationID, op.SchemaID, op.SchemaVersion
	spec.Binding.TenantID = signinTestTenant
	previous.Credential.TenantID = signinTestTenant
	intent := kernel.CredentialResetIntent{Replacement: previous, ExpectedEnabled: false}
	spec.Fields, _ = kernel.CredentialResetFields(intent)
	source, _ := identity.NewCommandID()
	flow, _ := identity.NewPreAuthTransactionID()
	now := time.Now().UTC()
	origin := password.EmailOTPResetGrantSpec{Reset: password.ResetGrantSpec{TenantID: signinTestTenant, UserID: "user", CredentialID: "password", CredentialVersion: 7, CredentialAuthorityVersion: 5, UserAuthorityVersion: 3, IdentifierID: "email", IdentifierVersion: 11, FactorVersion: 2, OriginCommandID: source, RecoveryPath: auth.RecoveryPathEmail, CallbackURL: "https://identity.test/reset", IssuedAt: now.Add(-time.Second).Truncate(time.Second), ExpiresAt: now.Add(time.Minute).Truncate(time.Second)}, FlowID: flow, ChallengeID: source, VerificationVersion: 1, PolicyVersion: spec.Binding.PolicyVersion, BrowserBinding: [32]byte{1}}
	profile, err := password.NewEmailOTPResetProfile(password.ResetProfileConfig{Issuer: "https://identity.test", Audience: "reset", MaximumLifetime: 2 * time.Minute, Callbacks: []string{origin.Reset.CallbackURL}, CurrentBindingKeyVersion: 1, RetainedBindingKeys: map[uint32][32]byte{1: {31}}})
	if err != nil {
		t.Fatal(err)
	}
	signer, _ := capability.NewHMACSHA256Signer("synthetic-reset", []byte(strings.Repeat("x", 32)))
	verifier, _ := capability.NewHMACSHA256Verifier([]byte(strings.Repeat("x", 32)))
	resolver, _ := capability.NewKeySet([]capability.Key{{Issuer: "https://identity.test", ID: "synthetic-reset", Verifier: verifier}})
	engine, _ := capability.NewService(capability.ServiceConfig{Issuer: "https://identity.test", Signer: signer, Resolver: resolver, Clock: time.Now, Limits: capability.DefaultLimits()})
	payload, err := profile.Payload(origin)
	if err != nil {
		t.Fatal(err)
	}
	payload.ID = "synthetic-selected-reset"
	proof, _, err := engine.Issue(ctx, payload)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = proof.Transfer(ctx, func(context.Context, []byte) error { return nil }) })
	grant, err := engine.Verify(ctx, proof, capability.Purpose(op.OperationID), "reset")
	if err != nil {
		t.Fatal(err)
	}
	code, _ := auth.NewOneTimeCode("123456")
	candidate, _ := primitive.NewSecret([]byte("synthetic-selected-reset-password"))
	t.Cleanup(candidate.Destroy)
	input, err := identity.NewFeatureOTPPasswordResetInputCommand(spec, candidate, proof, code, bearer.NewBearerCredential("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"))
	if err != nil {
		t.Fatal(err)
	}
	crypto, _ := primitive.New(hashPolicy)
	dummy, _ := crypto.Hash(ctx, []byte("synthetic-dummy"))
	calls := 0
	policy := signupScreeningPolicy(t, "identity.otp.password-reset")
	screening := password.HashPreparationConfig{Primitive: crypto, MinimumBytes: 8, MaximumBytes: 128, Timeout: time.Second, DummyHash: dummy, Policy: policy, Now: time.Now, Collect: func(ctx context.Context, actual risk.Context, borrowed primitive.Secret) ([]risk.Signal, error) {
		calls++
		observation := risk.PasswordObservation{ObservedAt: actual.Now, CheckedAt: actual.Now, ValidUntil: actual.Now.Add(time.Hour)}
		fact, err := policy.PasswordSignal(ctx, actual, observation)
		return []risk.Signal{fact}, err
	}}
	phase := &resetCompletionPhase{repository: &Repository{policy: hashPolicy}, original: input, origin: origin.Reset, grant: grant, consumption: kernel.CapabilityPlan{CapabilityID: payload.ID, Purpose: capability.Purpose(op.OperationID), ProofFingerprint: grant.EnvelopeDigest(), ReplayKeyVersion: 2, ReplayDigest: [32]byte{19}, MaxUses: 1, ExpiresAt: origin.Reset.ExpiresAt}, screening: screening, verifier: engine, selection: &emailOTPResetCompletion{service: &EmailOTPResetService{profile: profile}, origin: origin}}
	admission := signinTestAdmissionWithConfig(t, ctx, spec.Binding, signinTestRisk(t))
	return phase, admission, &calls
}

func TestEmailOTPResetGenerationKeepsSelectedAuthenticationAction(t *testing.T) {
	ctx := context.Background()
	phase, admission, calls := emailOTPResetGenerationFixture(t)
	generated, facts, err := phase.generateEmailOTPReset(ctx, admission)
	if err != nil {
		t.Fatal("selected generation denied before canonical hashing", err)
	}
	if _, ok := generated.OTPPasswordResetFeature(); !ok || *calls != 1 || len(facts) == 0 {
		t.Fatal("selected generation lost original custody or screening")
	}
	keys, err := keyring.New(map[string][]byte{"selected-output": bytes.Repeat([]byte{0x43}, 32)})
	if err != nil {
		t.Fatal(err)
	}
	crypto, err := envelope.NewService(keys)
	if err != nil {
		t.Fatal(err)
	}
	profile := [32]byte{0x44}
	wire, err := phase.repository.sealResetOutput(ctx, crypto, "selected-output", phase.original, 1, profile, generated, admission, facts)
	if err != nil {
		t.Fatal("original selected output could not be retained", err)
	}
	defer clear(wire)
	for range 2 {
		restored, retained, restoredFacts, err := phase.repository.restoreResetOutput(ctx, crypto, phase.original, 1, profile, wire)
		if err != nil {
			t.Fatal("selected output restoration failed", err)
		}
		want, _ := generated.OTPPasswordResetFeature()
		actual, _ := restored.OTPPasswordResetFeature()
		hash, proof, code, cookie, custody := restored.OTPPasswordResetCustody()
		_, originalProof, originalCode, originalCookie, _ := phase.original.OTPPasswordResetInputCustody()
		originalDigest, originalErr := originalCode.CommandDigest([32]byte{0x45}, "selected-code")
		restoredDigest, restoredErr := code.CommandDigest([32]byte{0x45}, "selected-code")
		if !custody || hash.Algorithm() == "" || proof.ValidateBounds(32, 4096) != nil || originalErr != nil || restoredErr != nil || originalDigest != restoredDigest || cookie.Token() != originalCookie.Token() || originalProof.ValidateBounds(32, 4096) != nil {
			t.Fatal("restoration changed selected compound custody")
		}
		if !reflect.DeepEqual(want, actual) || *calls != 1 {
			t.Fatal("restoration changed original metadata or repeated password preparation")
		}
		beforeAdmission, _ := json.Marshal(resetStoredAdmission(admission.Prepared()))
		afterAdmission, _ := json.Marshal(resetStoredAdmission(retained))
		beforeFacts, _ := json.Marshal(facts)
		afterFacts, _ := json.Marshal(restoredFacts)
		if !bytes.Equal(beforeAdmission, afterAdmission) || !bytes.Equal(beforeFacts, afterFacts) {
			t.Fatal("restoration changed signed original admission or screening facts")
		}
		if _, ordinary := restored.PasswordResetFeature(); ordinary {
			t.Fatal("selected output escaped as emailed-link reset")
		}
	}
	for _, generation := range []uint64{0, 2} {
		if _, _, _, err := phase.repository.restoreResetOutput(ctx, crypto, phase.original, generation, profile, wire); err == nil {
			t.Fatal("wrong generation restored selected output")
		}
	}
}

func TestEmailOTPResetGenerationDeniesBeforePasswordWork(t *testing.T) {
	for _, mode := range []string{"foreign-original", "expired-admission", "canceled", "breached"} {
		t.Run(mode, func(t *testing.T) {
			phase, admission, calls := emailOTPResetGenerationFixture(t)
			ctx := context.Background()
			wantCalls := 0
			switch mode {
			case "foreign-original":
				phase.emailOTP().origin.Reset.CredentialVersion++
			case "expired-admission":
				phase.screening.Now = func() time.Time { return admission.Prepared().Signals[0].ExpiresAt }
			case "canceled":
				var stop context.CancelFunc
				ctx, stop = context.WithCancel(ctx)
				stop()
			case "breached":
				wantCalls = 1
				phase.screening.Collect = func(ctx context.Context, actual risk.Context, _ primitive.Secret) ([]risk.Signal, error) {
					*calls++
					fact, err := phase.screening.Policy.PasswordSignal(ctx, actual, risk.PasswordObservation{ObservedAt: actual.Now, CheckedAt: actual.Now, ValidUntil: actual.Now.Add(time.Hour), BreachCount: 1})
					return []risk.Signal{fact}, err
				}
			}
			command, _, err := phase.generateEmailOTPReset(ctx, admission)
			if err == nil || command != (identity.Command{}) || *calls != wantCalls {
				t.Fatal("denied selected input produced material or repeated provider work")
			}
		})
	}
}

func TestEmailOTPResetPhaseRequiresTheWholeConsumingDeclaration(t *testing.T) {
	phase, _, _ := emailOTPResetGenerationFixture(t)
	spec, _ := phase.original.OTPPasswordResetInputFeature()
	phase.intent, _ = passwordResetIntent(spec)
	phase.emailOTP().plan = kernel.OTPAttemptPlan{Mode: kernel.OTPConsume, AttemptID: "selected-attempt", AttemptFingerprint: [32]byte{1}, FingerprintKeyVersion: 1, ChallengeID: string(phase.emailOTP().origin.ChallengeID), ScopeDigest: [32]byte{2}, DigestKeyVersion: 1, ExpectedVersion: 1}
	declaration, err := resetServiceAuditDeclaration(spec.Binding, spec.Operation, []kernel.ContributorDescriptor{phase.Descriptor()}, "credential", phase.origin.CredentialVersion, phase.origin.CredentialVersion+1, phase.origin.IssuedAt)
	if err != nil {
		t.Fatal(err)
	}
	declaration.Capability, declaration.OTP = &phase.consumption, &phase.emailOTP().plan
	declaration.Lifecycle.EventType = "password.reset.v1"
	if err := phase.ValidateFeaturePreparation(phase.original, declaration); err != nil {
		t.Fatal("exact selected declaration was rejected", err)
	}
	for _, change := range []struct {
		name  string
		apply func(*kernel.CommandPlan)
	}{
		{"missing-code", func(p *kernel.CommandPlan) { p.OTP = nil }},
		{"missing-capability", func(p *kernel.CommandPlan) { p.Capability = nil }},
		{"nonconsuming-code", func(p *kernel.CommandPlan) { copy := *p.OTP; copy.Mode = kernel.OTPCheck; p.OTP = &copy }},
		{"ordinary-link", func(p *kernel.CommandPlan) { copy := *p.Feature; copy.Operation = resetOperation(); p.Feature = &copy }},
		{"different-generation", func(p *kernel.CommandPlan) { copy := *p.OTP; copy.ExpectedVersion++; p.OTP = &copy }},
	} {
		t.Run(change.name, func(t *testing.T) {
			candidate := declaration
			change.apply(&candidate)
			if phase.ValidateFeaturePreparation(phase.original, candidate) == nil {
				t.Fatal("partial or substituted consuming declaration was accepted")
			}
		})
	}
	if err := phase.AdmitFeaturePreparation(context.Background(), kernel.Work{}, phase.original); err == nil {
		t.Fatal("detached Work granted selected preparation authority")
	}
}
