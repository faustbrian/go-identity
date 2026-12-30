package postgres

import (
	"context"
	"crypto/sha256"
	"errors"
	"strings"
	"testing"
	"time"

	bearerauth "github.com/faustbrian/go-authentication/v2"
	auth "github.com/faustbrian/go-authentication/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	kernel "github.com/faustbrian/go-identity/postgres"
)

// signinMFAFixture seals the mfa-required output of one original signin and
// builds the challenge phase that follows it, without IO.
func signinMFAFixture(t *testing.T) (*signinCallbackPhase, *oauthMFAChallengePhase) {
	t.Helper()
	start, out, request, now := signinCallbackInputFixture(t)
	start.service.config.IntentKey = [32]byte{99}
	stored, err := start.openTransaction(context.Background(), out.Binding, out.BindingCiphertext)
	if err != nil {
		t.Fatal(err)
	}
	flow, err := start.service.authenticateSigninCallback(context.Background(), request, stored, start.flow, out.StateProofCiphertext, now)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(flow.destroy)
	command, err := start.service.signinCallbackCommand(context.Background(), request, flow, nil)
	if err != nil {
		t.Fatal(err)
	}
	service := &SigninCompletionService{start: start.service, profile: [32]byte{17}, mfa: &signinMFAComposition{methods: []string{"security-key", "totp"}, lifetime: time.Minute, maxAttempts: 3}}
	service.config.Audience = "https://identity.example"
	// A redirect or form-post presentation cannot deliver the challenge, so it
	// never seals mfa-required; the fixture is the deliverable signin-token one.
	undeliverable := &signinCallbackPhase{service: service, original: command, flow: flow, request: request}
	if _, err := undeliverable.sealMFARequired(context.Background(), 1, signinMFAAccount(), 7, 4); err == nil {
		t.Fatal("an undeliverable presentation sealed mfa-required")
	}
	owner := &signinCallbackPhase{service: service, original: command, flow: flow, request: request, mfaDeliverable: true}
	wire, err := owner.sealMFARequired(context.Background(), 1, signinMFAAccount(), 7, 4)
	if err != nil {
		t.Fatal("seal mfa-required output", err)
	}
	output, err := owner.openRefusalOutput(context.Background(), 1, wire)
	if err != nil {
		t.Fatal("open output", err)
	}
	f, _ := command.Feature()
	signin := f.Binding
	b := oauthMFAChallengeBinding(signin)
	at := now.UTC().Truncate(time.Second)
	digest := sha256.Sum256(wire)
	flowSpec, err := flow.original.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	continuation, err := mfa.NewPartialAuthContinuation(mfa.ContinuationSpec{ID: "BQUFBQUFBQUFBQUFBQUFBQ", PrimaryProofID: auth.ProofID(signin.CommandID), PrimaryProofDigest: digest, PrimaryProofExpiresAt: at.Add(time.Minute), OAuthCommandID: signin.CommandID,
		TenantID: signin.TenantID, SubjectID: "CQkJCQkJCQkJCQkJCQkJCQ", SourcePreAuthID: identity.PreAuthTransactionID(signin.AnonymousFlowID), Origin: request.Origin, AllowedMethods: []string{"security-key", "totp"},
		PolicyVersion: b.PolicyVersion, FactorVersion: 7, RememberPolicy: flowSpec.Binding.Intent.Remember, Purpose: "identity.mfa.complete", Audience: "https://identity.example", IssuedAt: at, ExpiresAt: at.Add(time.Minute), MaxAttempts: 3, AttemptsRemaining: 3, State: mfa.Pending, Version: 1,
		OAuthCredential: mfa.OAuthCredentialBinding{CredentialID: "BAQEBAQEBAQEBAQEBAQEBA", CredentialVersion: 2, UserAuthorityVersion: 3, IdentifierAuthorityVersion: 4, CredentialAuthorityVersion: 5, GlobalAuthorityVersion: 1, TenantAuthorityVersion: 1}})
	if err != nil {
		t.Fatal("continuation", err)
	}
	challenge, err := identity.NewFeaturePreAuthCommand(identity.FeatureCommandSpec{Binding: b, Operation: kernel.OAuthMFAChallengeOperation()}, request.FlowCookie)
	if err != nil {
		t.Fatal("challenge command", err)
	}
	return owner, &oauthMFAChallengePhase{service: service, signin: owner, output: output, generation: 1, wire: wire, command: challenge, continuation: continuation}
}

// signinMFAAccount is the verified provider account of the fixture's user.
func signinMFAAccount() kernel.ProviderAccountAdmission {
	const user identity.UserID = "CQkJCQkJCQkJCQkJCQkJCQ"
	return kernel.ProviderAccountAdmission{Account: identity.Account{UserID: user}, Credential: kernel.CredentialAdmission{Credential: identity.CredentialRef{ID: "BAQEBAQEBAQEBAQEBAQEBA", UserID: user, Kind: identity.CredentialProvider, Version: 2}, UserAuthorityVersion: 3, IdentifierAuthorityVersion: 4, CredentialAuthorityVersion: 5}}
}

func TestSigninMFARequiredSealsOnlyTheVerifiedUserAndGenerations(t *testing.T) {
	owner, phase := signinMFAFixture(t)
	if phase.output.Reason != preparationRefusalMFA || phase.output.User != "CQkJCQkJCQkJCQkJCQkJCQ" || phase.output.FactorVersion != 7 || phase.output.PolicyVersion != 4 {
		t.Fatal("mfa-required output lost its user or generations", phase.output)
	}
	if phase.output.Credential != (oauthMFACredential{ID: "BAQEBAQEBAQEBAQEBAQEBA", Version: 2, UserAuthorityVersion: 3, IdentifierAuthorityVersion: 4, CredentialAuthorityVersion: 5}) {
		t.Fatal("mfa-required output lost its verified provider credential")
	}
	foreign := signinMFAAccount()
	foreign.Credential.Credential.UserID = "CgoKCgoKCgoKCgoKCgoKCg"
	if _, err := owner.sealMFARequired(context.Background(), 1, foreign, 7, 4); err == nil {
		t.Fatal("another user's credential was sealed as the signin's")
	}
	if refused, err := owner.RestoreOAuthSignupPreparationRefusal(context.Background(), owner.original, 1, phase.wire); err != nil || !refused {
		t.Fatal("the kernel's refusal terminal does not recognize mfa-required", err)
	}
	if _, err := owner.openRefusalOutput(context.Background(), 2, phase.wire); err == nil {
		t.Fatal("another generation opened the sealed output")
	}
	for name, output := range map[string]signupRefusalOutput{
		"no user":               {Schema: 1, Generation: 1, Reason: preparationRefusalMFA, FactorVersion: 7, PolicyVersion: 4, Credential: oauthMFACredential{ID: "BAQEBAQEBAQEBAQEBAQEBA", Version: 2, UserAuthorityVersion: 3, IdentifierAuthorityVersion: 4, CredentialAuthorityVersion: 5}},
		"no credential":         {Schema: 1, Generation: 1, Reason: preparationRefusalMFA, User: "CQkJCQkJCQkJCQkJCQkJCQ", FactorVersion: 7, PolicyVersion: 4},
		"credential on refusal": {Schema: 1, Generation: 1, Reason: preparationRefusalAccount, Credential: oauthMFACredential{ID: "BAQEBAQEBAQEBAQEBAQEBA", Version: 2, UserAuthorityVersion: 3, IdentifierAuthorityVersion: 4, CredentialAuthorityVersion: 5}},
		"no factor epoch":       {Schema: 1, Generation: 1, Reason: preparationRefusalMFA, User: "CQkJCQkJCQkJCQkJCQkJCQ", PolicyVersion: 4},
		"no policy epoch":       {Schema: 1, Generation: 1, Reason: preparationRefusalMFA, User: "CQkJCQkJCQkJCQkJCQkJCQ", FactorVersion: 7},
		"user on refusal":       {Schema: 1, Generation: 1, Reason: preparationRefusalAccount, User: "CQkJCQkJCQkJCQkJCQkJCQ"},
	} {
		if _, err := owner.sealRefusalOutput(context.Background(), output); err == nil {
			t.Fatal(name, "sealed")
		}
	}
	plain := *owner
	plain.service = &SigninCompletionService{start: owner.service.start, profile: owner.service.profile}
	if _, err := plain.sealMFARequired(context.Background(), 1, signinMFAAccount(), 7, 4); err == nil {
		t.Fatal("a service without MFA sealed mfa-required")
	}
	if refused, err := plain.RestoreOAuthSignupPreparationRefusal(context.Background(), owner.original, 1, phase.wire); err == nil || refused {
		t.Fatal("a service without MFA adopted mfa-required")
	}
	if _, handled, err := plain.mfaRequired(context.Background(), 1, signinMFAAccount(), identity.ForbiddenError{}); handled || err != nil {
		t.Fatal("a service without MFA continued an enrolled user")
	}
	if _, handled, err := owner.mfaRequired(context.Background(), 1, signinMFAAccount(), identity.UnavailableError{}); handled || err != nil {
		t.Fatal("a read outage became an MFA continuation")
	}
}

// Someone else's committed callback cannot take this signin's single
// continuation slot: the challenge must carry the derived command ID, this
// signin as its record, and the same browser, tenant and policy, and its
// sealed output opens only under its own original signin.
func TestOAuthMFAChallengeRefusesAnotherSigninsSlot(t *testing.T) {
	owner, phase := signinMFAFixture(t)
	f, _ := owner.original.Feature()
	signin := f.Binding
	b := oauthMFAChallengeBinding(signin)
	if !validOAuthMFAChallengeBinding(signin, b) || b.CommandID == signin.CommandID || b.RecordID != string(signin.CommandID) || oauthMFAChallengeCommandID(signin) != b.CommandID {
		t.Fatal("derived challenge binding refused or not derived")
	}
	if !phase.matches(phase.command) || phase.ValidateOAuthMFAChallenge(phase.command, mustScope(t, phase)) != nil {
		t.Fatal("the original challenge was refused")
	}
	for name, change := range map[string]func(*identity.CommandBinding){
		"chosen command ID": func(b *identity.CommandBinding) { b.CommandID = "BgYGBgYGBgYGBgYGBgYGBg" },
		"another signin":    func(b *identity.CommandBinding) { b.RecordID = "BwcHBwcHBwcHBwcHBwcHBw" },
		"another browser":   func(b *identity.CommandBinding) { b.AnonymousFlowID = "CAgICAgICAgICAgICAgICA" },
		"another tenant":    func(b *identity.CommandBinding) { b.TenantID = "tenant-b" },
		"another policy":    func(b *identity.CommandBinding) { b.PolicyVersion++ },
		"selected user":     func(b *identity.CommandBinding) { b.UserID = "CQkJCQkJCQkJCQkJCQkJCQ" },
	} {
		t.Run(name, func(t *testing.T) {
			bad := b
			change(&bad)
			if validOAuthMFAChallengeBinding(signin, bad) {
				t.Fatal("foreign challenge binding accepted")
			}
			command, err := identity.NewFeaturePreAuthCommand(identity.FeatureCommandSpec{Binding: bad, Operation: kernel.OAuthMFAChallengeOperation()}, owner.request.FlowCookie)
			if err == nil {
				candidate := *phase
				candidate.command = command
				if candidate.matches(command) {
					t.Fatal("foreign challenge command matched")
				}
			}
		})
	}
	// The same signin's output does not open under another original signin,
	// so a different browser's callback cannot present it as its own.
	other, otherPhase := signinMFAFixture(t)
	if _, err := other.openRefusalOutput(context.Background(), 1, phase.wire); err == nil {
		t.Fatal("another signin opened this signin's sealed output")
	}
	stolen := *otherPhase
	stolen.wire, stolen.output = phase.wire, phase.output
	if stolen.ValidateOAuthMFAChallenge(stolen.command, mustScope(t, &stolen)) == nil {
		t.Fatal("a challenge adopted another signin's sealed output")
	}
}

func TestOAuthMFAChallengeRefusesSubstitutedDeclarations(t *testing.T) {
	_, phase := signinMFAFixture(t)
	m := mustScope(t, phase)
	for name, change := range map[string]func(*kernel.MFAContinuationPlan, *oauthMFAChallengePhase){
		"another user":   func(m *kernel.MFAContinuationPlan, _ *oauthMFAChallengePhase) { m.UserID = "CgoKCgoKCgoKCgoKCgoKCg" },
		"factor moved":   func(m *kernel.MFAContinuationPlan, _ *oauthMFAChallengePhase) { m.FactorVersion++ },
		"another digest": func(m *kernel.MFAContinuationPlan, _ *oauthMFAChallengePhase) { m.ScopeDigest = [32]byte{1} },
		"output user": func(_ *kernel.MFAContinuationPlan, p *oauthMFAChallengePhase) {
			p.output.User = "CgoKCgoKCgoKCgoKCgoKCg"
		},
		"other output": func(_ *kernel.MFAContinuationPlan, p *oauthMFAChallengePhase) {
			p.wire = append([]byte(nil), p.wire[:len(p.wire)-1]...)
		},
		"refusal output": func(_ *kernel.MFAContinuationPlan, p *oauthMFAChallengePhase) {
			p.output.Reason = preparationRefusalAccount
		},
	} {
		t.Run(name, func(t *testing.T) {
			candidate, plan := *phase, m
			change(&plan, &candidate)
			if candidate.ValidateOAuthMFAChallenge(candidate.command, plan) == nil {
				t.Fatal("substituted declaration accepted")
			}
		})
	}
	foreign := *phase
	foreign.signin = &signinCallbackPhase{service: phase.service, original: phase.signin.original, flow: phase.signin.flow, request: phase.signin.request, mfaDeliverable: true}
	foreign.signin.request.FlowCookie = bearerauth.NewBearerCredential("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
	if foreign.matches(phase.command) {
		t.Fatal("a challenge without the original browser cookie matched")
	}
	if err := phase.checkAt(mustScope(t, phase).ExpiresAt); err == nil {
		t.Fatal("an expired continuation passed its window")
	}
}

func TestSigninMFAMethodsAndComposition(t *testing.T) {
	for _, good := range [][]string{{"totp"}, {"otp", "recovery-code"}, {"security-key"}, {"totp", "otp", "recovery-code", "security-key"}} {
		if _, err := freezeSigninMFAMethods(good); err != nil {
			t.Fatal("supported selection refused", good, err)
		}
	}
	for _, bad := range [][]string{nil, {"recovery-code"}, {"sms"}, {"totp", "totp"}, {"totp", "otp", "recovery-code", "security-key", "passkey"}} {
		if _, err := freezeSigninMFAMethods(bad); err == nil {
			t.Fatal("invalid selection accepted", bad)
		}
	}
	// Only a selection with a completable method composes: otherwise every
	// enrolled user would be refused.
	for selection, want := range map[string]bool{"totp": true, "otp,totp": true, "otp": false, "security-key": false, "otp,recovery-code": false, "totp,recovery-code": true, "recovery-code": false} {
		if completableSelection(strings.Split(selection, ",")) != want {
			t.Fatal("completable selection misjudged", selection)
		}
	}
	var none *SigninCompletionService
	if _, err := none.WithMFA(SigninMFAConfig{}); err == nil {
		t.Fatal("nil service accepted MFA")
	}
	if _, err := (&SigninCompletionService{start: &SigninService{}, signup: &signupState{}}).WithMFA(SigninMFAConfig{AllowedMethods: []string{"totp"}}); err == nil {
		t.Fatal("signup-mode service accepted MFA")
	}
	if err := none.CheckMFAReadiness(context.Background()); !errors.As(err, new(identity.InvalidInputError)) {
		t.Fatal("readiness without MFA did not refuse", err)
	}
}

func mustScope(t *testing.T, p *oauthMFAChallengePhase) kernel.MFAContinuationPlan {
	t.Helper()
	m, err := p.scope()
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// The mfa-required signin is not a failure: the kernel audits it as
// step_up_required, and the signin plan cannot carry failure counters or risk
// evidence, so its refusal terminal charges nothing toward lockout.
func TestSigninMFARequiredIsNotAFailure(t *testing.T) {
	owner, phase := signinMFAFixture(t)
	mfa, err := owner.OAuthSigninMFARequired(context.Background(), owner.original, 1, phase.wire)
	if err != nil || !mfa {
		t.Fatal("mfa-required refusal not reported for its audit", err)
	}
	account, err := owner.sealPreparationRefusal(context.Background(), 1, preparationRefusalAccount)
	if err != nil {
		t.Fatal(err)
	}
	if mfa, err := owner.OAuthSigninMFARequired(context.Background(), owner.original, 1, account); err != nil || mfa {
		t.Fatal("an ordinary account refusal reported as mfa-required", err)
	}
	if _, err := owner.OAuthSigninMFARequired(context.Background(), phase.command, 1, phase.wire); err == nil {
		t.Fatal("another command reported this signin's refusal")
	}
	feature, proof := owner.registration(), owner.flow.statePlan
	plan := kernel.CommandPlan{Feature: &feature, SubjectType: "authentication_attempt", Capability: &proof, Lifecycle: &kernel.LifecyclePlan{EventType: "session.created.v1"}, Audits: []kernel.AuditPlan{{EventType: "identity.oauth.handle_callback"}}}
	if err := owner.ValidateFeatureCommand(owner.original, plan); err != nil {
		t.Fatal("ordinary signin plan refused", err)
	}
	counted := plan
	counted.CommandCounters = &kernel.CommandCounterPlan{PolicyVersion: 1}
	if err := owner.ValidateFeatureCommand(owner.original, counted); err == nil {
		t.Fatal("signin plan admitted failure counters")
	}
	risky := plan
	risky.RiskEvidence = &kernel.RiskEvidencePlan{}
	if err := owner.ValidateFeatureCommand(owner.original, risky); err == nil {
		t.Fatal("signin plan admitted risk evidence")
	}
}
