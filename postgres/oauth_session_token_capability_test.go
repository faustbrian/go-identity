package postgres

import (
	"bytes"
	"context"
	"crypto/sha256"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

type sessionTokenCapabilityFeature struct{ scopeFeatureParticipant }

func (*sessionTokenCapabilityFeature) Descriptor() ContributorDescriptor {
	return ContributorDescriptor{Owner: "oauth-server/postgres", ContractID: "identity.oauth-server", Version: 1}
}

type sessionTokenCapabilityFinalFeature struct{ sessionTokenCapabilityFeature }

func (*sessionTokenCapabilityFinalFeature) CheckFeatureCommit(context.Context, Work, identity.Command) error {
	return nil
}

func (*sessionTokenCapabilityFinalFeature) ValidateFeaturePreparation(identity.Command, CommandPlan) error {
	return nil
}

func (*sessionTokenCapabilityFinalFeature) AdmitFeaturePreparation(context.Context, Work, identity.Command) error {
	return invalidWork()
}

func (*sessionTokenCapabilityFinalFeature) GenerateFeaturePreparation(context.Context, identity.Command, uint64) ([]byte, error) {
	return nil, invalidPreparation()
}

func (*sessionTokenCapabilityFinalFeature) RestoreFeaturePreparation(context.Context, identity.Command, uint64, []byte) (identity.Command, CommandPlan, error) {
	return identity.Command{}, CommandPlan{}, invalidPreparation()
}

type sessionTokenCapabilityAudit struct{ planAuditContributor }

func (*sessionTokenCapabilityAudit) RecoverParticipant(context.Context, RecoveryWork) (RecoveryStatus, error) {
	return RecoveryUnknown, nil
}

type sessionTokenCapabilityLifecycle struct{ planLifecycleContributor }

func (*sessionTokenCapabilityLifecycle) RecoverParticipant(context.Context, RecoveryWork) (RecoveryStatus, error) {
	return RecoveryUnknown, nil
}

type sessionTokenCapabilityCounter struct{ commandCounterProbe }

func (*sessionTokenCapabilityCounter) CheckCommandCounters(context.Context, CommandCounterAdmissionWork) error {
	return nil
}

func sessionTokenCapabilityFixture(t *testing.T) (identity.CommandBinding, CommandPlan) {
	t.Helper()
	_, _, p := featurePlanFixture(t)
	b := codecBinding()
	op := oauthSessionTokenOperation()
	b.OperationID, b.SchemaID, b.SchemaVersion = op.OperationID, op.SchemaID, op.SchemaVersion
	b.ActorKind, b.ActorID, b.RecordID = authorization.SubjectUser, identity.ActorID(b.UserID), "session-access-a"
	p.Feature = &FeatureRegistration{Operation: op, Contributor: (&sessionTokenCapabilityFeature{}).Descriptor()}
	p.Contributors[0] = (&Repository{}).Descriptor()
	p.Contributors[3] = p.Feature.Contributor
	p.SubjectType = "oauth_access"
	p.Audits[0].EventType, p.Audits[0].RetentionClass = "identity.oauth-server.session-token", "protected"
	p.Lifecycle = &LifecyclePlan{EventType: "oauth.session_access.issued.v1", AfterVersion: 1}
	p.Capability = &CapabilityPlan{CapabilityID: "session-exchange-proof", Purpose: "identity.oauth-server.session-token", ReplayDigest: [32]byte{3}, ReplayKeyVersion: 1, ProofFingerprint: [32]byte{4}, ExpiresAt: time.Unix(1800000000, 0).UTC(), MaxUses: 1}
	p.CommandCounters = &CommandCounterPlan{PolicyVersion: 1, Fingerprint: [32]byte{5}}
	p.Contributors = append(p.Contributors, (&commandCounterProbe{}).Descriptor(), (&capabilityExecutionProbe{}).Descriptor())
	seed, err := securityMutationAudit(t.Context(), b, 0, 1, time.Unix(1700000000, 0).UTC(), "committed", p.Audits[0].EventType, p.SubjectType, b.RecordID, "protected", true)
	if err != nil {
		t.Fatal(err)
	}
	p.Audits[0].BindingDigest, err = FeatureAuditBindingDigest(b, op, p.SubjectType, seed)
	if err != nil {
		t.Fatal(err)
	}
	return b, p
}

func sessionTokenCapabilityRegistry(t *testing.T, p CommandPlan, final bool) *ContributorRegistry {
	t.Helper()
	owner := sessionTokenCapabilityFeature{scopeFeatureParticipant{operations: []identity.FeatureOperation{p.Feature.Operation}}}
	var feature Contributor = &owner
	if final {
		feature = &sessionTokenCapabilityFinalFeature{owner}
	}
	entries := []Contributor{&Repository{}, &sessionTokenCapabilityAudit{planAuditContributor{registryContributor{p.Contributors[1]}}}, &sessionTokenCapabilityLifecycle{planLifecycleContributor{registryContributor{p.Contributors[2]}}}, feature, &sessionTokenCapabilityCounter{}, &capabilityExecutionProbe{}}
	r, err := NewContributorRegistry(entries)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestOAuthSessionTokenCapabilityRequiresExactAuthenticatedBinding(t *testing.T) {
	b, p := sessionTokenCapabilityFixture(t)
	if err := validateCapabilityPlan(b, p.Capability); err != nil {
		t.Fatal("exact authenticated session exchange cannot consume its one-use proof", err)
	}
	for name, change := range map[string]func(*identity.CommandBinding, *CapabilityPlan){
		"schema":         func(b *identity.CommandBinding, _ *CapabilityPlan) { b.SchemaID = "other" },
		"schema version": func(b *identity.CommandBinding, _ *CapabilityPlan) { b.SchemaVersion++ },
		"operation": func(b *identity.CommandBinding, _ *CapabilityPlan) {
			b.OperationID = "identity.oauth-server.token-exchange"
		},
		"other actor":       func(b *identity.CommandBinding, _ *CapabilityPlan) { b.ActorID = "another-user" },
		"service actor":     func(b *identity.CommandBinding, _ *CapabilityPlan) { b.ActorKind = authorization.SubjectServiceAccount },
		"api key actor":     func(b *identity.CommandBinding, _ *CapabilityPlan) { b.ActorKind = authorization.SubjectAPIKey },
		"missing user":      func(b *identity.CommandBinding, _ *CapabilityPlan) { b.UserID = "" },
		"anonymous flow":    func(b *identity.CommandBinding, _ *CapabilityPlan) { b.AnonymousFlowID = "flow-a" },
		"missing target":    func(b *identity.CommandBinding, _ *CapabilityPlan) { b.RecordID = "" },
		"foreign purpose":   func(_ *identity.CommandBinding, p *CapabilityPlan) { p.Purpose = "identity.oauth.callback" },
		"zero uses":         func(_ *identity.CommandBinding, p *CapabilityPlan) { p.MaxUses = 0 },
		"multiple uses":     func(_ *identity.CommandBinding, p *CapabilityPlan) { p.MaxUses = 2 },
		"zero replay":       func(_ *identity.CommandBinding, p *CapabilityPlan) { p.ReplayDigest = [32]byte{} },
		"zero replay key":   func(_ *identity.CommandBinding, p *CapabilityPlan) { p.ReplayKeyVersion = 0 },
		"zero proof":        func(_ *identity.CommandBinding, p *CapabilityPlan) { p.ProofFingerprint = [32]byte{} },
		"fractional expiry": func(_ *identity.CommandBinding, p *CapabilityPlan) { p.ExpiresAt = p.ExpiresAt.Add(time.Nanosecond) },
	} {
		t.Run(name, func(t *testing.T) {
			binding, proof := b, *p.Capability
			change(&binding, &proof)
			if err := validateCapabilityPlan(binding, &proof); err == nil {
				t.Fatal("foreign or reusable session proof admitted")
			}
		})
	}
}

func TestOAuthSessionTokenCapabilityHistoryPreservesOriginalProof(t *testing.T) {
	b, p := sessionTokenCapabilityFixture(t)
	fp := [32]byte{1}
	wire, err := encodeFeaturePlan(b, fp, p)
	if err != nil {
		t.Fatal("session exchange proof cannot be frozen", err)
	}
	got, err := decodeFeaturePlan(b, fp, wire)
	if err != nil || got.Capability == nil || *got.Capability != *p.Capability || got.CommandCounters == nil || *got.CommandCounters != *p.CommandCounters || got.Digest != sha256.Sum256(wire) || got.Feature == nil || *got.Feature != *p.Feature {
		t.Fatal("session exchange history lost its original proof", err)
	}
	for _, change := range []func(*CapabilityPlan){
		func(p *CapabilityPlan) { p.CapabilityID = "other-proof" },
		func(p *CapabilityPlan) { p.ReplayDigest[1]++ },
		func(p *CapabilityPlan) { p.ReplayKeyVersion++ },
		func(p *CapabilityPlan) { p.ProofFingerprint[1]++ },
		func(p *CapabilityPlan) { p.ExpiresAt = p.ExpiresAt.Add(time.Second) },
	} {
		other := p
		proof := *p.Capability
		other.Capability = &proof
		change(other.Capability)
		digest, err := FeaturePlanDigest(b, fp, other)
		if err != nil || digest == got.Digest {
			t.Fatal("substituted session proof is not bound", err)
		}
	}
	for n := range wire {
		if _, err := decodeFeaturePlan(b, fp, wire[:n]); err == nil {
			t.Fatalf("truncated session proof admitted at %d", n)
		}
	}
	for _, invalid := range [][]byte{append(bytes.Clone(wire), 0), bytes.Replace(wire, cborText(string(p.Capability.Purpose)), cborText("identity.oauth.callback"), 1)} {
		if _, err := decodeFeaturePlan(b, fp, invalid); err == nil {
			t.Fatal("noncanonical or foreign session proof admitted")
		}
	}
	base := p
	base.Capability, base.Contributors = nil, p.Contributors[:5]
	if _, err := FeaturePlanDigest(b, fp, base); err == nil {
		t.Fatal("proof-free session exchange admitted")
	}
	plain, err := encodeFeaturePlanMode(b, fp, base, true)
	if err != nil {
		t.Fatal("internal session proof base unavailable", err)
	}
	if _, err := decodeFeaturePlan(b, fp, plain); err == nil {
		t.Fatal("proof-free historical base escaped its closed envelope")
	}
	nested := cborMap(map[string][]byte{
		"base": cborBytes(wire), "profile": cborText("identity-oauth-session-token-proof-v1"), "version": cborUint(1),
		"capability":  encodeCapabilityPlan(p.Capability),
		"contributor": cborMap(map[string][]byte{"owner": cborText("capability/postgres"), "contract_id": cborText("capability.one-use"), "version": cborUint(1)}),
	})
	if _, err := decodeFeaturePlan(b, fp, nested); err == nil {
		t.Fatal("recursive session proof history admitted")
	}
}

func TestOAuthSessionTokenCapabilityRejectsIncompletePlans(t *testing.T) {
	for name, change := range map[string]func(*identity.CommandBinding, *CommandPlan){
		"missing proof":       func(_ *identity.CommandBinding, p *CommandPlan) { p.Capability = nil },
		"missing counters":    func(_ *identity.CommandBinding, p *CommandPlan) { p.CommandCounters = nil },
		"zero counter policy": func(_ *identity.CommandBinding, p *CommandPlan) { p.CommandCounters.PolicyVersion = 0 },
		"unbound counters":    func(_ *identity.CommandBinding, p *CommandPlan) { p.CommandCounters.Fingerprint = [32]byte{} },
		"foreign actor":       func(b *identity.CommandBinding, _ *CommandPlan) { b.ActorID = "other-user" },
		"future schema": func(b *identity.CommandBinding, p *CommandPlan) {
			b.SchemaVersion++
			p.Feature.Operation.SchemaVersion++
		},
		"foreign owner": func(_ *identity.CommandBinding, p *CommandPlan) {
			p.Feature.Contributor.ContractID = "other"
			p.Contributors[3] = p.Feature.Contributor
		},
		"issuance":                 func(_ *identity.CommandBinding, p *CommandPlan) { p.CapabilityIssuance = issuanceTestPlan() },
		"delivery":                 func(_ *identity.CommandBinding, p *CommandPlan) { p.Delivery = deliveryTestPlan() },
		"OTP":                      func(_ *identity.CommandBinding, p *CommandPlan) { p.OTP = &OTPAttemptPlan{} },
		"foreign capability owner": func(_ *identity.CommandBinding, p *CommandPlan) { p.Contributors[5].ContractID = "other" },
		"missing capability owner": func(_ *identity.CommandBinding, p *CommandPlan) { p.Contributors = p.Contributors[:5] },
	} {
		t.Run(name, func(t *testing.T) {
			b, p := sessionTokenCapabilityFixture(t)
			change(&b, &p)
			if _, err := FeaturePlanDigest(b, [32]byte{1}, p); err == nil {
				t.Fatal("incomplete or foreign session exchange plan admitted")
			}
		})
	}
}

func TestOAuthSessionTokenCapabilityAdmissionRequiresFinalOwner(t *testing.T) {
	b, p := sessionTokenCapabilityFixture(t)
	r := sessionTokenCapabilityRegistry(t, p, true)
	p.Contributors = r.Descriptors()
	fp := [32]byte{1}
	var err error
	p.Digest, err = FeaturePlanDigest(b, fp, p)
	if err != nil {
		t.Fatal("session proof digest unavailable", err)
	}
	for _, preparation := range []bool{false, true} {
		if admitted, err := r.admitFeaturePlanMode(b, fp, p, preparation); err != nil || admitted == nil || admitted.capability == nil || *admitted.capability != *p.Capability {
			t.Fatalf("session exchange admission mode %t lost capability: %v", preparation, err)
		}
		withoutFinal := sessionTokenCapabilityRegistry(t, p, false)
		if admitted, err := withoutFinal.admitFeaturePlanMode(b, fp, p, preparation); err == nil || admitted != nil {
			t.Fatal("session exchange admitted without final authority check")
		}
	}
	command := featureCodecCommand(t, identity.FeatureCommandSpec{Binding: b, Operation: p.Feature.Operation})
	owner := &sessionTokenCapabilityFinalFeature{}
	if err := validateFeatureCommand(owner, command, p); err != nil {
		t.Fatal("exact session proof failed pure validation", err)
	}
	withoutCounters := p
	withoutCounters.CommandCounters = nil
	if err := validateFeatureCommand(owner, command, withoutCounters); err == nil {
		t.Fatal("pure validation omitted privileged risk counters")
	}
	p.Capability = nil
	if err := validateFeatureCommand(owner, command, p); err == nil {
		t.Fatal("pure validation omitted the required session proof")
	}
}

func TestOAuthSessionTokenCapabilityPreparationRetainsOriginalConsumption(t *testing.T) {
	b, p := sessionTokenCapabilityFixture(t)
	c, _, _ := coordinatorFixture(t)
	c.registry = sessionTokenCapabilityRegistry(t, p, true)
	p.Contributors = c.registry.Descriptors()
	command := featureCodecCommand(t, identity.FeatureCommandSpec{Binding: b, Operation: p.Feature.Operation})
	prepared, err := c.PrepareFeaturePreparationPlan(command, p)
	if err != nil || prepared.Capability == nil || *prepared.Capability != *p.Capability || prepared.CommandCounters == nil || *prepared.CommandCounters != *p.CommandCounters {
		t.Fatal("session exchange cannot prepare with its original proof and counters", err)
	}
	if !preparationFinalDeclaration(b, prepared, prepared) {
		t.Fatal("session exchange cannot preserve its original consuming declaration")
	}
	for name, change := range map[string]func(*CommandPlan){
		"removed proof":     func(p *CommandPlan) { p.Capability = nil },
		"substituted proof": func(p *CommandPlan) { p.Capability.ProofFingerprint[1]++ },
		"renewed expiry":    func(p *CommandPlan) { p.Capability.ExpiresAt = p.Capability.ExpiresAt.Add(time.Second) },
		"removed counters":  func(p *CommandPlan) { p.CommandCounters = nil },
		"changed counters":  func(p *CommandPlan) { p.CommandCounters.Fingerprint[1]++ },
		"added issuance":    func(p *CommandPlan) { p.CapabilityIssuance = issuanceTestPlan() },
		"added delivery":    func(p *CommandPlan) { p.Delivery = deliveryTestPlan() },
	} {
		t.Run(name, func(t *testing.T) {
			final := prepared
			proof, counters := *prepared.Capability, *prepared.CommandCounters
			final.Capability, final.CommandCounters = &proof, &counters
			change(&final)
			if preparationFinalDeclaration(b, prepared, final) {
				t.Fatal("session preparation changed original proof or charged counters")
			}
		})
	}
}
