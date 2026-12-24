package postgres

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v2"
	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
)

// oauthMFAPlanFixture is the challenge that follows an OAuth signin's sealed
// mfa-required output: the original anonymous browser flow, no selected user
// on the binding, and only the continuation and its child.
const oauthMFASigninID identity.CommandID = "BAQEBAQEBAQEBAQEBAQEBA"

func oauthMFAPlanFixture(t testing.TB) (identity.CommandBinding, CommandPlan) {
	t.Helper()
	b := codecBinding()
	// The record is the sealed signin command this challenge follows.
	b.UserID, b.RecordID = "", string(oauthMFASigninID)
	if b.AnonymousFlowID == "" {
		b.AnonymousFlowID = "AwMDAwMDAwMDAwMDAwMDAw"
	}
	op := OAuthMFAChallengeOperation()
	b.OperationID, b.SchemaID, b.SchemaVersion = op.OperationID, op.SchemaID, op.SchemaVersion
	expires := time.Unix(1800000000, 0).UTC()
	owner := OAuthMFAChallengeDescriptor()
	p := CommandPlan{
		Feature:            &FeatureRegistration{Contributor: owner, Operation: op},
		Contributors:       []ContributorDescriptor{(&Repository{}).Descriptor(), {Owner: "audit/postgres", ContractID: "audit.records", Version: 1}, {Owner: "outbox/postgres", ContractID: "identity.lifecycle", Version: 1}, owner},
		SubjectType:        "authentication_attempt",
		Lifecycle:          &LifecyclePlan{EventType: "mfa.challenge.created.v1", AfterVersion: 1},
		Audits:             []AuditPlan{{EventType: "identity.oauth.mfa_challenge", SchemaVersion: 1, BindingDigest: [32]byte{1}, RetentionClass: "protected", RetentionPolicyVersion: 1, RequiredRecordCount: 1, MaxRecordBytes: 16384, MaxAggregateBytes: 16384, Required: true}},
		MFAContinuation:    &MFAContinuationPlan{ID: "AQEBAQEBAQEBAQEBAQEBAQ", UserID: "factor-user", ScopeDigest: [32]byte{7}, PolicyVersion: 2, FactorVersion: 3, IssuedAt: expires.Add(-time.Minute), ExpiresAt: expires},
		CapabilityIssuance: issuanceTestPlan(),
	}
	p.CapabilityIssuance.MFAContinuationUserID = p.MFAContinuation.UserID
	p.CapabilityIssuance.Grants[0].CapabilityID = string(p.MFAContinuation.ID)
	p.CapabilityIssuance.Grants[0].Purpose = "identity.mfa.complete"
	p.CapabilityIssuance.Grants[0].ExpiresAt = expires
	p.Contributors = append(p.Contributors, p.CapabilityIssuance.Contributor)
	return b, p
}

func TestOAuthMFAChallengeIsAnExactRegisteredFeature(t *testing.T) {
	if !featureContributorOwns(OAuthMFAChallengeDescriptor(), OAuthMFAChallengeOperation()) {
		t.Fatal("OAuth MFA challenge is not registered")
	}
	op := OAuthMFAChallengeOperation()
	for name, other := range map[string]identity.FeatureOperation{
		"another owner":  {Owner: "identity/password", OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: 1, RecordRequirement: op.RecordRequirement, SubjectRequirement: op.SubjectRequirement},
		"another schema": {Owner: op.Owner, OperationID: op.OperationID, SchemaID: "oauth-mfa-challenge-v2", SchemaVersion: 1, RecordRequirement: op.RecordRequirement, SubjectRequirement: op.SubjectRequirement},
		"user subject":   {Owner: op.Owner, OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: 1, RecordRequirement: op.RecordRequirement},
	} {
		if featureContributorOwns(OAuthMFAChallengeDescriptor(), other) {
			t.Fatalf("%s accepted", name)
		}
	}
	if featureContributorOwns(ContributorDescriptor{Owner: "identity/oauth/postgres", ContractID: "identity.oauth.signin", Version: 1}, op) {
		t.Fatal("signin contributor owns the MFA challenge")
	}
}

func TestOAuthMFAPlanRetainsTheChallengeWithoutSession(t *testing.T) {
	b, p := oauthMFAPlanFixture(t)
	wire, err := encodeFeaturePlan(b, [32]byte{1}, p)
	if err != nil {
		t.Fatal("OAuth MFA challenge plan refused", err)
	}
	got, err := decodeFeaturePlan(b, [32]byte{1}, wire)
	if err != nil || got.MFAContinuation == nil || *got.MFAContinuation != *p.MFAContinuation || got.Capability != nil || got.CapabilityIssuance == nil ||
		got.CapabilityIssuance.Grants[0] != p.CapabilityIssuance.Grants[0] || *got.Lifecycle != *p.Lifecycle {
		t.Fatal("OAuth continuation, child or challenge-only lifecycle lost", err)
	}
	again, err := encodeFeaturePlan(b, [32]byte{1}, got)
	if err != nil || !bytes.Equal(wire, again) {
		t.Fatal("OAuth challenge is not canonical", err)
	}
	for i := range wire {
		if _, err := decodeFeaturePlan(b, [32]byte{1}, wire[:i]); err == nil {
			t.Fatal("truncated OAuth challenge accepted")
		}
	}
	for _, source := range []func(*testing.T) (identity.CommandBinding, CommandPlan){passwordMFAPlanFixture, verificationMFAPlanFixture} {
		foreign, _ := source(t)
		if _, err := decodeFeaturePlan(foreign, [32]byte{1}, wire); err == nil {
			t.Fatal("OAuth challenge relabeled as another primary")
		}
	}
	passkey, passkeyPlan := passkeyMFAPlanFixture(t)
	passkeyWire, err := encodeFeaturePlan(passkey, [32]byte{1}, passkeyPlan)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := decodeFeaturePlan(b, [32]byte{1}, passkeyWire); err == nil {
		t.Fatal("passkey challenge relabeled as OAuth")
	}
}

func TestOAuthMFAPlanRejectsForeignOrSessionProducingScope(t *testing.T) {
	for name, change := range map[string]func(*identity.CommandBinding, *CommandPlan){
		"selected user on binding":     func(b *identity.CommandBinding, _ *CommandPlan) { b.UserID = "factor-user" },
		"no browser flow":              func(b *identity.CommandBinding, _ *CommandPlan) { b.AnonymousFlowID = "" },
		"premature session":            func(_ *identity.CommandBinding, p *CommandPlan) { p.Lifecycle.EventType = "session.created.v1" },
		"versioned lifecycle":          func(_ *identity.CommandBinding, p *CommandPlan) { p.Lifecycle.AfterVersion = 2 },
		"unversioned lifecycle":        func(_ *identity.CommandBinding, p *CommandPlan) { p.Lifecycle.AfterVersion = 0 },
		"synthetic primary capability": func(_ *identity.CommandBinding, p *CommandPlan) { p.Capability = &CapabilityPlan{} },
		"foreign child": func(_ *identity.CommandBinding, p *CommandPlan) {
			p.CapabilityIssuance.MFAContinuationUserID = "foreign-user"
		},
		"zero policy": func(_ *identity.CommandBinding, p *CommandPlan) { p.MFAContinuation.PolicyVersion = 0 },
		"zero factor": func(_ *identity.CommandBinding, p *CommandPlan) { p.MFAContinuation.FactorVersion = 0 },
		"long continuation": func(_ *identity.CommandBinding, p *CommandPlan) {
			p.MFAContinuation.IssuedAt = p.MFAContinuation.ExpiresAt.Add(-6 * time.Minute)
		},
		"continuation is cmd": func(b *identity.CommandBinding, p *CommandPlan) { p.MFAContinuation.ID = b.CommandID },
		"no signin record":    func(b *identity.CommandBinding, _ *CommandPlan) { b.RecordID = "" },
		"malformed record":    func(b *identity.CommandBinding, _ *CommandPlan) { b.RecordID = "signin" },
		"record is challenge": func(b *identity.CommandBinding, _ *CommandPlan) { b.RecordID = string(b.CommandID) },
		"record is continuation": func(b *identity.CommandBinding, p *CommandPlan) {
			b.RecordID = string(p.MFAContinuation.ID)
		},
		"foreign owner": func(_ *identity.CommandBinding, p *CommandPlan) { p.Feature.Contributor.Owner = "foreign/postgres" },
		"signin contract": func(_ *identity.CommandBinding, p *CommandPlan) {
			p.Feature.Contributor.ContractID = "identity.oauth.signin"
		},
	} {
		t.Run(name, func(t *testing.T) {
			b, p := oauthMFAPlanFixture(t)
			change(&b, &p)
			if _, err := encodeFeaturePlan(b, [32]byte{1}, p); err == nil {
				t.Fatal("foreign or session-producing OAuth challenge admitted")
			}
		})
	}
}

func TestOAuthMFAPlanFreezesGeneratedOriginalScope(t *testing.T) {
	b, final := oauthMFAPlanFixture(t)
	original := final
	original.CapabilityIssuance = nil
	original.Contributors = append([]ContributorDescriptor(nil), final.Contributors[:len(final.Contributors)-1]...)
	original.MFAContinuation = &MFAContinuationPlan{UserID: final.MFAContinuation.UserID, PolicyVersion: final.MFAContinuation.PolicyVersion, FactorVersion: final.MFAContinuation.FactorVersion}
	if !preparationFinalDeclaration(b, original, final) {
		t.Fatal("journal-owned child generation cannot finish OAuth preparation")
	}
	changed := final
	changed.MFAContinuation = cloneMFAContinuationPlan(final.MFAContinuation)
	changed.MFAContinuation.FactorVersion++
	if preparationFinalDeclaration(b, original, changed) {
		t.Fatal("generated OAuth challenge borrowed a newer factor epoch")
	}
	changed.MFAContinuation = cloneMFAContinuationPlan(final.MFAContinuation)
	changed.MFAContinuation.UserID = "another-user"
	if preparationFinalDeclaration(b, original, changed) {
		t.Fatal("generated OAuth challenge selected another user")
	}
}

type oauthMFAValidationParticipant struct {
	outputPreparationParticipant
	expected  identity.Command
	challenge MFAContinuationPlan
}

func (*oauthMFAValidationParticipant) Descriptor() ContributorDescriptor {
	return OAuthMFAChallengeDescriptor()
}
func (*oauthMFAValidationParticipant) CheckFeatureCommit(context.Context, Work, identity.Command) error {
	return invalidWork()
}
func (p *oauthMFAValidationParticipant) ValidateOAuthMFAChallenge(c identity.Command, m MFAContinuationPlan) error {
	if c != p.expected || m != p.challenge {
		return invalidPlan()
	}
	return nil
}

func TestOAuthMFAValidationRequiresTheOriginalBrowserAndOwner(t *testing.T) {
	b, final := oauthMFAPlanFixture(t)
	spec := identity.FeatureCommandSpec{Binding: b, Operation: final.Feature.Operation}
	command, err := identity.NewFeaturePreAuthCommand(spec, auth.NewBearerCredential(base64.RawURLEncoding.EncodeToString(make([]byte, 32))))
	if err != nil {
		t.Fatal(err)
	}
	owner := &oauthMFAValidationParticipant{expected: command, challenge: *final.MFAContinuation}
	if err := validateMFAContinuation(owner, command, final); err != nil {
		t.Fatal("original OAuth browser custody denied", err)
	}
	plain, err := identity.NewFeatureCommand(spec)
	if err != nil {
		t.Fatal(err)
	}
	owner.expected = plain
	if err := validateMFAContinuation(owner, plain, final); err == nil {
		t.Fatal("a command without the browser flow passed")
	}
	owner.expected = command
	if err := validateMFAContinuation(&passkeyMFAValidationParticipant{expected: command, challenge: *final.MFAContinuation}, command, final); err == nil {
		t.Fatal("passkey owner replaced the OAuth owner")
	}
	owner.challenge.FactorVersion++
	if err := validateMFAContinuation(owner, command, final); err == nil {
		t.Fatal("owner validation result ignored")
	}
}

func TestOAuthMFAChallengeRequiresExactProtectedInvocation(t *testing.T) {
	for _, mode := range []string{"current", "foreign", "returned", "preparation", "closed", "generation mismatch", "missing challenge", "missing child", "synthetic primary", "selected user", "foreign origin"} {
		t.Run(mode, func(t *testing.T) {
			b, p := oauthMFAPlanFixture(t)
			owner := &oauthMFAValidationParticipant{}
			frozen := &admittedKernelPlan{binding: b, feature: p.Feature, lifecycle: p.Lifecycle, fingerprint: [32]byte{7}, mfaContinuation: cloneMFAContinuationPlan(p.MFAContinuation), issuance: cloneCapabilityIssuancePlan(p.CapabilityIssuance), subjectType: p.SubjectType}
			for _, d := range p.Contributors {
				frozen.contributors = append(frozen.contributors, registeredContributor{descriptor: d})
			}
			w := Work{state: &workState{ctx: context.Background(), binding: b, generation: 1, feature: p.Feature, lifecycle: &workLifecycle{plan: *p.Lifecycle}, featureInvocation: owner, featureApplying: true, execution: &domainExecution{reservation: &reservationState{plan: frozen, journal: journalReservation{generation: 1}}}}}
			candidate := owner
			switch mode {
			case "foreign":
				candidate = &oauthMFAValidationParticipant{}
			case "returned":
				w.state.featureInvocation = nil
			case "preparation":
				w.state.featureApplying = false
			case "closed":
				w.state.closed = true
			case "generation mismatch":
				w.state.generation++
			case "missing challenge":
				frozen.mfaContinuation = nil
			case "missing child":
				frozen.issuance = nil
			case "synthetic primary":
				frozen.capability = &CapabilityPlan{}
			case "selected user":
				frozen.binding.UserID = "factor-user"
				w.state.binding = frozen.binding
			case "foreign origin":
				frozen.feature.Operation.Owner = "identity/password"
			}
			got, err := w.OAuthMFAChallenge(candidate)
			if mode != "current" {
				if err == nil || got != (MFAContinuationPlan{}) {
					t.Fatal("foreign or unusable invocation acquired the OAuth challenge")
				}
				return
			}
			if err != nil || got != *p.MFAContinuation {
				t.Fatal("original OAuth scope lost", err)
			}
			w.state.issuance = &workIssuance{plan: cloneCapabilityIssuancePlan(p.CapabilityIssuance)}
			payload := capability.Payload{ID: string(got.ID), Subject: string(got.UserID), Tenant: string(b.TenantID), Operation: "identity.mfa.complete", Resource: "mfa/continuations/" + string(got.ID), CorrelationID: string(oauthMFASigninID), IssuedAt: got.IssuedAt, NotBefore: got.IssuedAt, ExpiresAt: got.ExpiresAt, Caveats: map[string]string{"mfa.profile": "identity-mfa-continuation-v1", "mfa.scope": hex.EncodeToString(got.ScopeDigest[:])}}
			if subject, err := magicLinkMFAIssuanceSubject(w, payload); err != nil || subject != got.UserID {
				t.Fatal("OAuth child cannot be staged", err)
			}
			for _, correlation := range []string{string(b.CommandID), "", "malformed", "AgICAgICAgICAgICAgICAg"} {
				payload.CorrelationID = correlation
				if subject, err := magicLinkMFAIssuanceSubject(w, payload); err == nil || subject != "" {
					t.Fatal("child staged without its original signin correlation", correlation)
				}
			}
			r := RecoveryWork{state: &recoveryWorkState{work: w, entry: registeredContributor{descriptor: owner.Descriptor(), contributor: owner}, plan: frozen, active: true}}
			if got, err := r.OAuthMFAChallenge(owner); err != nil || got != *p.MFAContinuation {
				t.Fatal("recovery lost the OAuth scope", err)
			}
			if got, err := r.OAuthMFAChallenge(&oauthMFAValidationParticipant{}); err == nil || got != (MFAContinuationPlan{}) {
				t.Fatal("foreign recovery owner acquired the OAuth scope")
			}
			r.state.active = false
			if got, err := r.OAuthMFAChallenge(owner); err == nil || got != (MFAContinuationPlan{}) {
				t.Fatal("returned recovery owner acquired the OAuth scope")
			}
		})
	}
}
