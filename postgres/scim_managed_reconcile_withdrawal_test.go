package postgres

import (
	"context"
	"math"
	"reflect"
	"testing"
	"time"

	"github.com/faustbrian/go-audit"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

func scimManagedWithdrawalFixture(t *testing.T) (identity.FeatureCommandSpec, CommandPlan) {
	t.Helper()
	registration := SCIMManagedReconcileWithdrawalRegistration()
	binding := identity.CommandBinding{
		CommandID: "AAAAAAAAAAAAAAAAAAAABA", TenantID: "AAAAAAAAAAAAAAAAAAAAAg", UserID: "AAAAAAAAAAAAAAAAAAAABQ",
		ActorID: "AAAAAAAAAAAAAAAAAAAABg", ActorKind: authorization.SubjectUser, RecordID: "AAAAAAAAAAAAAAAAAAAAAQ",
		OperationID: registration.Operation.OperationID, SchemaID: registration.Operation.SchemaID, SchemaVersion: 1,
		PolicyID: "original-apply-policy", PolicyVersion: 3, CorrelationID: "AAAAAAAAAAAAAAAAAAAACA",
	}
	commitment := [32]byte{9}
	spec := identity.FeatureCommandSpec{Binding: binding, Operation: registration.Operation,
		Fields: []identity.FeatureField{{Name: "organization.directory-membership", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: commitment[:]}}}}
	plan := CommandPlan{Feature: &registration, SubjectType: "scim_user",
		SCIMManagedReconcileWithdrawal: &SCIMManagedReconcileWithdrawalPlan{ParentCommandID: identity.CommandID(binding.CorrelationID), Commitment: commitment, ContributionVersion: 7},
		Contributors: []ContributorDescriptor{
			{Owner: "identity/postgres", ContractID: "identity.domain", Version: 1}, registration.Contributor,
			{Owner: "audit/postgres", ContractID: "identity.security_audit", Version: 1},
		},
		Audits: []AuditPlan{{EventType: registration.Operation.OperationID, SchemaVersion: 1, Required: true,
			BindingDigest:  securityAuditScopeDigest(binding, &registration.Operation, "scim_user", binding.RecordID, audit.ActorHuman, "identity-feature-audit-binding-v1"),
			RetentionClass: "protected", RetentionPolicyVersion: 17, RequiredRecordCount: 1, MaxRecordBytes: 16384, MaxAggregateBytes: 16384}},
	}
	return spec, plan
}

func TestSCIMManagedWithdrawalAdmissionBindsOriginalMembershipCommitment(t *testing.T) {
	spec, plan := scimManagedWithdrawalFixture(t)
	command, err := identity.NewFeatureCommand(spec)
	if err != nil || !validSCIMManagedReconcileWithdrawalCommand(command, plan) {
		t.Fatal("original human administrator's membership-only child denied", err)
	}
	for _, variant := range []struct {
		name   string
		change func(*identity.FeatureCommandSpec, *CommandPlan)
	}{
		{"foreign command commitment", func(s *identity.FeatureCommandSpec, _ *CommandPlan) { s.Fields[0].Value.Bytes = make([]byte, 32) }},
		{"foreign retained commitment", func(_ *identity.FeatureCommandSpec, p *CommandPlan) { p.SCIMManagedReconcileWithdrawal.Commitment[0]++ }},
		{"missing retained parent", func(_ *identity.FeatureCommandSpec, p *CommandPlan) {
			p.SCIMManagedReconcileWithdrawal.ParentCommandID = ""
		}},
		{"foreign correlation", func(s *identity.FeatureCommandSpec, _ *CommandPlan) {
			s.Binding.CorrelationID = "AAAAAAAAAAAAAAAAAAAACQ"
		}},
		{"self parent", func(s *identity.FeatureCommandSpec, p *CommandPlan) {
			s.Binding.CorrelationID = string(s.Binding.CommandID)
			p.SCIMManagedReconcileWithdrawal.ParentCommandID = s.Binding.CommandID
		}},
		{"service actor", func(s *identity.FeatureCommandSpec, _ *CommandPlan) {
			s.Binding.ActorKind = authorization.SubjectServiceAccount
		}},
		{"zero contribution version", func(_ *identity.FeatureCommandSpec, p *CommandPlan) {
			p.SCIMManagedReconcileWithdrawal.ContributionVersion = 0
		}},
		{"overflow contribution version", func(_ *identity.FeatureCommandSpec, p *CommandPlan) {
			p.SCIMManagedReconcileWithdrawal.ContributionVersion = math.MaxUint64
		}},
		{"missing retained marker", func(_ *identity.FeatureCommandSpec, p *CommandPlan) { p.SCIMManagedReconcileWithdrawal = nil }},
		{"extra field", func(s *identity.FeatureCommandSpec, _ *CommandPlan) {
			s.Fields = append(s.Fields, identity.FeatureField{Name: "apply", Value: identity.FeatureValue{Kind: identity.FeatureBool, Bool: true}})
		}},
		{"resource projection lifecycle", func(_ *identity.FeatureCommandSpec, p *CommandPlan) {
			p.Lifecycle = &LifecyclePlan{EventType: "identity.scim.user_updated.v1", BeforeVersion: 7, AfterVersion: 8}
		}},
		{"core identity update", func(_ *identity.FeatureCommandSpec, p *CommandPlan) { p.SCIMUserUpdate = &SCIMUserUpdatePlan{} }},
		{"dry-run authority", func(_ *identity.FeatureCommandSpec, p *CommandPlan) { p.SCIMReconcileDryRunVersion = 7 }},
		{"extra contributor", func(_ *identity.FeatureCommandSpec, p *CommandPlan) {
			p.Contributors = append(p.Contributors, ContributorDescriptor{Owner: "outbox/postgres", ContractID: "identity.lifecycle", Version: 1})
		}},
		{"foreign owner", func(_ *identity.FeatureCommandSpec, p *CommandPlan) {
			p.Feature.Contributor.ContractID = "identity.scim.managed-reconcile"
		}},
		{"duplicate domain", func(_ *identity.FeatureCommandSpec, p *CommandPlan) { p.Contributors[2] = p.Contributors[0] }},
		{"unprotected audit", func(_ *identity.FeatureCommandSpec, p *CommandPlan) { p.Audits[0].RetentionClass = "standard" }},
		{"optional audit", func(_ *identity.FeatureCommandSpec, p *CommandPlan) { p.Audits[0].Required = false }},
		{"foreign audit binding", func(_ *identity.FeatureCommandSpec, p *CommandPlan) { p.Audits[0].BindingDigest[0]++ }},
		{"extra audit", func(_ *identity.FeatureCommandSpec, p *CommandPlan) { p.Audits = append(p.Audits, p.Audits[0]) }},
		{"delivery authority", func(_ *identity.FeatureCommandSpec, p *CommandPlan) { p.Delivery = &DeliveryPlan{} }},
		{"capability authority", func(_ *identity.FeatureCommandSpec, p *CommandPlan) { p.Capability = &CapabilityPlan{} }},
		{"counter authority", func(_ *identity.FeatureCommandSpec, p *CommandPlan) { p.CommandCounters = &CommandCounterPlan{} }},
		{"session bearer authority", func(_ *identity.FeatureCommandSpec, p *CommandPlan) { p.SessionBearerSourceVersion = 1 }},
		{"OAuth access authority", func(_ *identity.FeatureCommandSpec, p *CommandPlan) { p.OAuthAccountAccessTokenGeneration = 1 }},
	} {
		t.Run(variant.name, func(t *testing.T) {
			spec, plan := scimManagedWithdrawalFixture(t)
			variant.change(&spec, &plan)
			command, err := identity.NewFeatureCommand(spec)
			if err != nil {
				t.Fatal("negative fixture must reach native closed admission", err)
			}
			if validSCIMManagedReconcileWithdrawalCommand(command, plan) {
				t.Fatal("foreign scope or undeclared effect admitted")
			}
		})
	}
}

func TestSCIMManagedWithdrawalCannotSelectDryRunOrBulk(t *testing.T) {
	for _, operation := range []string{"identity.scim.connection-reconcile", "identity.scim.bulk.user-update", "identity.scim.user-update"} {
		spec, plan := scimManagedWithdrawalFixture(t)
		spec.Operation.OperationID = operation
		spec.Binding.OperationID = operation
		command, err := identity.NewFeatureCommand(spec)
		if err != nil {
			t.Fatal(err)
		}
		if validSCIMManagedReconcileWithdrawalCommand(command, plan) {
			t.Fatal("unrelated operation acquired membership-only child authority")
		}
	}
}

func TestSCIMManagedApplyAndWithdrawalNeverSharePlanAuthority(t *testing.T) {
	parentBinding, _, parent, _ := scimApplyPreparationFixture(t)
	childSpec, child := scimManagedWithdrawalFixture(t)
	child.SCIMReconcileApply = cloneSCIMManagedReconcileApply(parent.SCIMReconcileApply)
	parent.SCIMManagedReconcileWithdrawal = cloneSCIMManagedReconcileWithdrawal(child.SCIMManagedReconcileWithdrawal)
	for _, candidate := range []struct {
		binding identity.CommandBinding
		plan    CommandPlan
	}{
		{parentBinding, parent}, {childSpec.Binding, child},
	} {
		if wire, err := encodeFeaturePlan(candidate.binding, [32]byte{1}, candidate.plan); err == nil || len(wire) != 0 {
			t.Fatal("combined parent and child markers acquired retained authority")
		}
		if wire, err := encodeKernelPlan(candidate.binding, [32]byte{1}, candidate.plan); err == nil || len(wire) != 0 {
			t.Fatal("SCIM feature markers acquired kernel authority")
		}
	}
	for _, applyMarker := range []bool{false, true} {
		binding, _, dryRun := scimManagedReconcileDryRunFixture(t)
		if applyMarker {
			dryRun.SCIMReconcileApply = cloneSCIMManagedReconcileApply(parent.SCIMReconcileApply)
		} else {
			dryRun.SCIMManagedReconcileWithdrawal = cloneSCIMManagedReconcileWithdrawal(child.SCIMManagedReconcileWithdrawal)
		}
		if wire, err := encodeFeaturePlan(binding, [32]byte{1}, dryRun); err == nil || len(wire) != 0 {
			t.Fatal("dry-run acquired Apply preparation or withdrawal authority")
		}
	}
}

func TestSCIMManagedApplyPlanPreservesFullWidthConnectionVersionAndOwnedSnapshots(t *testing.T) {
	binding, _, parent, _ := scimApplyPreparationFixture(t)
	parent.SCIMReconcileApply.ConnectionVersion = math.MaxUint64
	wire, err := encodeFeaturePlan(binding, [32]byte{1}, parent)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := decodeFeaturePlan(binding, [32]byte{1}, wire)
	if err != nil || decoded.SCIMReconcileApply == nil || decoded.SCIMReconcileApply.ConnectionVersion != math.MaxUint64 {
		t.Fatal("unchanged connection preparation narrowed original revision", err)
	}
	_, child := scimManagedWithdrawalFixture(t)
	frozen := &admittedKernelPlan{scimReconcileApply: cloneSCIMManagedReconcileApply(parent.SCIMReconcileApply),
		scimManagedReconcileWithdrawal: cloneSCIMManagedReconcileWithdrawal(child.SCIMManagedReconcileWithdrawal)}
	snapshot := frozen.snapshot()
	snapshot.SCIMReconcileApply.CandidateDigest[0]++
	snapshot.SCIMManagedReconcileWithdrawal.Commitment[0]++
	if *frozen.scimReconcileApply != *parent.SCIMReconcileApply || *frozen.scimManagedReconcileWithdrawal != *child.SCIMManagedReconcileWithdrawal {
		t.Fatal("returned plan snapshot changed original native custody")
	}
}

func TestSCIMManagedWithdrawalRetainsOnlyOriginalChildPlan(t *testing.T) {
	spec, plan := scimManagedWithdrawalFixture(t)
	fingerprint := [32]byte{1}
	wire, err := encodeFeaturePlan(spec.Binding, fingerprint, plan)
	if err != nil {
		t.Fatal("membership-only child must retain without a resource lifecycle", err)
	}
	decoded, err := decodeFeaturePlan(spec.Binding, fingerprint, wire)
	if err != nil {
		t.Fatal("original child plan cannot recover", err)
	}
	decoded.Digest = [32]byte{}
	if !reflect.DeepEqual(decoded, plan) {
		t.Fatal("retention changed original parent, commitment or contribution revision")
	}
	for _, change := range []func(*identity.CommandBinding){
		func(b *identity.CommandBinding) { b.CorrelationID = "AAAAAAAAAAAAAAAAAAAACQ" },
		func(b *identity.CommandBinding) { b.RecordID = "AAAAAAAAAAAAAAAAAAAACQ" },
		func(b *identity.CommandBinding) { b.ActorID = "AAAAAAAAAAAAAAAAAAAACQ" },
		func(b *identity.CommandBinding) { b.UserID = "AAAAAAAAAAAAAAAAAAAACQ" },
		func(b *identity.CommandBinding) { b.TenantID = "AAAAAAAAAAAAAAAAAAAACQ" },
		func(b *identity.CommandBinding) { b.PolicyVersion++ },
	} {
		foreign := spec.Binding
		change(&foreign)
		if _, err := decodeFeaturePlan(foreign, fingerprint, wire); err == nil {
			t.Fatal("foreign binding recovered original membership-only authority")
		}
	}
	if _, err := decodeFeaturePlan(spec.Binding, [32]byte{2}, wire); err == nil {
		t.Fatal("foreign fingerprint recovered original membership-only authority")
	}

	_, ordinaryCommand, ordinaryPlan := featurePlanFixture(t)
	ordinarySpec, _ := ordinaryCommand.Feature()
	ordinaryPlan.SCIMManagedReconcileWithdrawal = cloneSCIMManagedReconcileWithdrawal(plan.SCIMManagedReconcileWithdrawal)
	if wire, err := encodeFeaturePlan(ordinarySpec.Binding, fingerprint, ordinaryPlan); err == nil || len(wire) != 0 {
		t.Fatal("ordinary feature retained foreign withdrawal authority")
	}
	_, dryRunCommand, dryRunPlan := scimManagedReconcileDryRunFixture(t)
	dryRunSpec, _ := dryRunCommand.Feature()
	dryRunPlan.SCIMManagedReconcileWithdrawal = cloneSCIMManagedReconcileWithdrawal(plan.SCIMManagedReconcileWithdrawal)
	if wire, err := encodeFeaturePlan(dryRunSpec.Binding, fingerprint, dryRunPlan); err == nil || len(wire) != 0 {
		t.Fatal("dry-run acquired withdrawal authority")
	}
}

func TestSCIMManagedWithdrawalCommandValidationCannotBeDelegatedAway(t *testing.T) {
	spec, plan := scimManagedWithdrawalFixture(t)
	command, err := identity.NewFeatureCommand(spec)
	if err != nil {
		t.Fatal(err)
	}
	if err := validateFeatureCommand(&scimWithdrawalAdmissionParticipant{}, command, plan); err != nil {
		t.Fatal("original closed child denied by kernel validation", err)
	}
	spec.Fields = append(spec.Fields, identity.FeatureField{Name: "projection", Value: identity.FeatureValue{Kind: identity.FeatureBool, Bool: true}})
	command, err = identity.NewFeatureCommand(spec)
	if err != nil {
		t.Fatal(err)
	}
	if err := validateFeatureCommand(&scimWithdrawalAdmissionParticipant{}, command, plan); err == nil {
		t.Fatal("permissive contributor bypassed closed membership-only command validation")
	}
}

func TestSCIMManagedWithdrawalObservationRequiresOriginalContributionSuccessor(t *testing.T) {
	spec, plan := scimManagedWithdrawalFixture(t)
	command, err := identity.NewFeatureCommand(spec)
	if err != nil {
		t.Fatal(err)
	}
	claim, err := prepareClaim(command, [32]byte{1})
	if err != nil {
		t.Fatal(err)
	}
	fingerprint := claimFingerprint([32]byte{1}, claim.canonical)
	wire, err := encodeFeaturePlan(spec.Binding, fingerprint, plan)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	until := now.Add(time.Second)
	state, class, resultVersion := "committed", "committed", int32(1)
	base := commandObservation{tenant: string(spec.Binding.TenantID), purpose: spec.Binding.OperationID, scope: claim.safeFields,
		state: &state, now: now, until: &until, plan: wire, fingerprint: fingerprint[:], class: &class, resultVersion: &resultVersion}
	query, _ := queryInputs(spec.Binding)
	for _, variant := range []struct {
		name          string
		before, after uint64
		want          bool
	}{
		{"original contribution successor", 7, 8, true},
		{"foreign contribution successor", 8, 9, false},
	} {
		t.Run(variant.name, func(t *testing.T) {
			observed := base
			observed.result, err = encodeJournalResult(claim, identity.CommandResult{Binding: spec.Binding,
				Outcome: identity.CommitOutcomeCommitted, AuditEventID: "audit-a",
				Feature: &identity.FeatureReceipt{Operation: plan.Feature.Operation, BeforeVersion: variant.before, AfterVersion: variant.after}})
			if err != nil {
				t.Fatal("structurally valid receipt required", err)
			}
			got, err := commandReceipt(query, observed, nil)
			if variant.want {
				if err != nil || got.Outcome != identity.CommitOutcomeCommitted || got.Feature == nil || got.Feature.BeforeVersion != 7 || got.Feature.AfterVersion != 8 {
					t.Fatal("original membership-only receipt lost", err)
				}
			} else if err == nil || got.Outcome != identity.CommitOutcomeInvalid {
				t.Fatal("foreign contribution revision disclosed as original child", err)
			}
		})
	}
}

type scimWithdrawalAdmissionParticipant struct{}

func (*scimWithdrawalAdmissionParticipant) Descriptor() ContributorDescriptor {
	return SCIMManagedReconcileWithdrawalRegistration().Contributor
}
func (*scimWithdrawalAdmissionParticipant) FeatureOperations() []identity.FeatureOperation {
	return []identity.FeatureOperation{SCIMManagedReconcileWithdrawalRegistration().Operation}
}
func (*scimWithdrawalAdmissionParticipant) ValidateFeatureCommand(identity.Command, CommandPlan) error {
	return nil
}
func (*scimWithdrawalAdmissionParticipant) ApplyFeature(context.Context, Work, identity.Command) (identity.FeatureReceipt, error) {
	panic("admission-only fixture must not execute a withdrawal")
}
func (*scimWithdrawalAdmissionParticipant) CheckFeatureCommit(context.Context, Work, identity.Command) error {
	panic("admission-only fixture must not claim native final checks")
}
func (*scimWithdrawalAdmissionParticipant) RecoverParticipant(context.Context, RecoveryWork) (RecoveryStatus, error) {
	panic("admission-only fixture must not fabricate native recovery")
}
