package postgres

import (
	"context"
	"reflect"
	"testing"

	"github.com/faustbrian/go-audit"
	identity "github.com/faustbrian/go-identity"
)

func scimGroupAddPreparationFixture(t *testing.T) (identity.CommandBinding, identity.Command, CommandPlan, []byte) {
	t.Helper()
	b, previous, plan, wire := scimApplyPreparationFixture(t)
	registration := SCIMManagedReconcileGroupAddRegistration()
	b.SchemaID = registration.Operation.SchemaID
	spec, _ := previous.Feature()
	spec.Binding, spec.Operation = b, registration.Operation
	command, err := identity.NewFeatureCommand(spec)
	if err != nil {
		t.Fatal(err)
	}
	plan.Feature = &registration
	plan.Audits[0].BindingDigest = securityAuditScopeDigest(b, &registration.Operation, plan.SubjectType, b.RecordID, audit.ActorHuman, "identity-feature-audit-binding-v1")
	return b, command, plan, wire
}

func TestSCIMManagedReconcileGroupAddPreparationRetainsDistinctOriginal(t *testing.T) {
	b, command, plan, _ := scimGroupAddPreparationFixture(t)
	legacy, _, legacyPlan, _ := scimApplyPreparationFixture(t)
	if b.SchemaID == legacy.SchemaID || !validSCIMManagedReconcileApplyCommand(command, plan) || !featureContributorOwns(plan.Feature.Contributor, plan.Feature.Operation) {
		t.Fatal("selected Group add lacks distinct protected preparation custody")
	}
	encoded, err := encodeFeaturePlan(b, [32]byte{1}, plan)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := decodeFeaturePlan(b, [32]byte{1}, encoded)
	if err != nil {
		t.Fatal(err)
	}
	decoded.Digest = [32]byte{}
	if !reflect.DeepEqual(decoded, plan) || validSCIMManagedReconcileApplyPlan(legacy, plan) || validSCIMManagedReconcileApplyPlan(b, legacyPlan) {
		t.Fatal("Group add or legacy withdrawal was reinterpreted under another schema")
	}
	for _, edit := range []func(*identity.CommandBinding, *CommandPlan){
		func(b *identity.CommandBinding, p *CommandPlan) {
			b.SchemaID += ".foreign"
			p.Feature.Operation.SchemaID = b.SchemaID
		},
		func(_ *identity.CommandBinding, p *CommandPlan) { p.Feature.Contributor.Version++ },
		func(_ *identity.CommandBinding, p *CommandPlan) { p.SCIMReconcileApply.CandidateDigest[0] ^= 1 },
		func(_ *identity.CommandBinding, p *CommandPlan) { p.Lifecycle = &LifecyclePlan{} },
		func(_ *identity.CommandBinding, p *CommandPlan) { p.SCIMUserUpdate = &SCIMUserUpdatePlan{} },
	} {
		changedBinding, original, changed, _ := scimGroupAddPreparationFixture(t)
		edit(&changedBinding, &changed)
		if validSCIMManagedReconcileApplyCommand(original, changed) {
			t.Fatal("foreign schema, effect or candidate acquired selected Group preparation")
		}
	}
}

type scimGroupAddPreparationParticipant struct {
	scimApplyPreparationParticipant
}

func (*scimGroupAddPreparationParticipant) FeatureOperations() []identity.FeatureOperation {
	return []identity.FeatureOperation{SCIMManagedReconcileGroupAddRegistration().Operation}
}

func TestSCIMManagedReconcileGroupAddPreparationStagesOnlyOriginalAndRecoversCustody(t *testing.T) {
	b, command, plan, wire := scimGroupAddPreparationFixture(t)
	owner := &scimGroupAddPreparationParticipant{}
	frozen := &admittedKernelPlan{binding: b, feature: plan.Feature, fingerprint: [32]byte{7}, scimReconcileApply: plan.SCIMReconcileApply}
	w := Work{state: &workState{ctx: context.Background(), binding: b, generation: 3, feature: plan.Feature,
		featureInvocation: owner, featureApplying: true, featureApplyCommand: &command, sqlStarted: true,
		execution: &domainExecution{reservation: &reservationState{plan: frozen, journal: journalReservation{generation: 3}}}}}
	if err := w.StageSCIMManagedReconcileApplyPreparation(owner, wire); err != nil {
		t.Fatal("exact Group add preparation could not stage", err)
	}
	w.state.featureApplying, w.state.featureCommitting = false, true
	w.state.featureApplyCommand, w.state.featureCommitCommand = nil, &command
	if err := w.ConfirmSCIMManagedReconcileApplyPreparation(owner, wire); err != nil {
		t.Fatal("exact Group add preparation could not confirm", err)
	}
	recovery := RecoveryWork{state: &recoveryWorkState{work: Work{state: &workState{ctx: context.Background(), binding: b}},
		entry: registeredContributor{contributor: owner, descriptor: owner.Descriptor()}, plan: frozen, active: true}}
	got, fingerprint, err := recovery.SCIMManagedReconcileApplyCommandIdentity(owner)
	if err != nil || got != b || fingerprint != frozen.fingerprint {
		t.Fatal("original Group add recovery lost authenticated command custody", err)
	}
}

func TestSCIMManagedReconcileGroupAddPreparationObservesOnlyCommittedOriginal(t *testing.T) {
	b, command, plan, _ := scimGroupAddPreparationFixture(t)
	_, _, observed, key := scimApplyCommittedObservationFixture(t)
	claim, err := prepareClaim(command, key)
	if err != nil {
		t.Fatal(err)
	}
	fingerprint := claimFingerprint(key, claim.canonical)
	observed.scope, observed.fingerprint = claim.safeFields, fingerprint[:]
	observed.plan, err = encodeFeaturePlan(b, fingerprint, plan)
	if err != nil {
		t.Fatal(err)
	}
	version := plan.SCIMReconcileApply.ConnectionVersion
	observed.result, err = encodeJournalResult(claim, identity.CommandResult{Binding: b, Outcome: identity.CommitOutcomeCommitted,
		AuditEventID: "actual-prepared-audit", Feature: &identity.FeatureReceipt{Operation: plan.Feature.Operation, BeforeVersion: version, AfterVersion: version}})
	if err != nil {
		t.Fatal(err)
	}
	reader := &scimApplyGenerationReader{t: t, observed: observed}
	observed.scimApplyGeneration = nil
	if err := readObservedSCIMApplyGeneration(t.Context(), reader, []byte{1}, &observed); err != nil || reader.calls != 1 || observed.scimApplyGeneration == nil {
		t.Fatal("original Group add generation snapshot was not selected", err)
	}
	c, caller := scimApplyObservationCoordinator(t, command, observed, key)
	c.registry, err = NewContributorRegistry([]Contributor{&scimGroupAddPreparationParticipant{}})
	if err != nil {
		t.Fatal(err)
	}
	result, selected, gotFingerprint, generation, err := c.ObserveSCIMManagedReconcileApplyPreparation(t.Context(), command, caller)
	if err != nil || result.Binding != b || selected != *plan.SCIMReconcileApply || gotFingerprint != fingerprint || generation != ^uint64(0) {
		t.Fatal("committed Group add original custody was not recovered", err)
	}
	for _, state := range []string{"pending", "aborted"} {
		changed := observed
		changed.state = &state
		if _, _, _, err := checkSCIMApplyCommittedObservation(command, changed, c.keys.retained); err == nil {
			t.Fatal("noncommitted Group add became protected preparation")
		}
	}
	_, legacyCommand, _, _ := scimApplyPreparationFixture(t)
	if _, _, _, err := checkSCIMApplyCommittedObservation(legacyCommand, observed, c.keys.retained); err == nil {
		t.Fatal("Group add history was reinterpreted as a withdrawal")
	}
}
