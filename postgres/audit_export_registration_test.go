package postgres

import (
	"context"
	"reflect"
	"testing"

	"github.com/faustbrian/go-audit"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

func auditExportPlanFixture(t *testing.T) (identity.CommandBinding, CommandPlan) {
	t.Helper()
	registration := AuditExportRegistration()
	if registration != (FeatureRegistration{
		Contributor: ContributorDescriptor{Owner: "audit/postgres", ContractID: "identity.security_audit", Version: 1},
		Operation: identity.FeatureOperation{Owner: "audit", OperationID: "identity.audit.export", SchemaID: "identity-audit-export-v1", SchemaVersion: 1,
			RecordRequirement: identity.FeatureRecordRequired, VersionPolicy: identity.FeatureVersionSequentialOrUnchanged},
	}) {
		t.Fatal("audit export did not select its closed, same-instance audit owner")
	}
	binding := codecBinding()
	binding.OperationID = registration.Operation.OperationID
	binding.SchemaID = registration.Operation.SchemaID
	binding.SchemaVersion = registration.Operation.SchemaVersion
	binding.ActorKind = authorization.SubjectUser
	binding.ActorID = identity.ActorID(binding.UserID)
	binding.RecordID = "Investigation-1"
	binding.CorrelationID = string(binding.CommandID)
	digest := securityAuditScopeDigest(binding, &registration.Operation, "audit_investigation", binding.RecordID, audit.ActorHuman, "identity-audit-export-binding-v1")
	coordinator, _, _ := coordinatorFixture(t)
	return binding, CommandPlan{
		Feature: &registration, SubjectType: "audit_investigation",
		Contributors: []ContributorDescriptor{coordinator.registry.state.entries[0].descriptor, registration.Contributor},
		Audits: []AuditPlan{{EventType: "identity.audit.export", SchemaVersion: 1, BindingDigest: digest,
			RetentionPolicyVersion: 17, RequiredRecordCount: 1, MaxRecordBytes: 16384, MaxAggregateBytes: 16384,
			Required: true, RetentionClass: "protected"}},
	}
}

func TestAuditExportPlanRetainsOnlyTheExactProtectedEffect(t *testing.T) {
	binding, plan := auditExportPlanFixture(t)
	fingerprint := [32]byte{1}
	wire, err := encodeFeaturePlan(binding, fingerprint, plan)
	if err != nil {
		t.Fatal("exact export plan should not require a fictitious lifecycle mutation", err)
	}
	decoded, err := decodeFeaturePlan(binding, fingerprint, wire)
	if err != nil {
		t.Fatal("exact audit-only plan cannot recover", err)
	}
	decoded.Digest = [32]byte{}
	if !reflect.DeepEqual(decoded, plan) {
		t.Fatal("recovered plan changed the exact owner, investigation or declared protected effect")
	}
	for _, variant := range []struct {
		name string
		edit func(*identity.CommandBinding, *CommandPlan)
	}{
		{"other human", func(b *identity.CommandBinding, _ *CommandPlan) { b.ActorID = "other-human" }},
		{"service actor", func(b *identity.CommandBinding, _ *CommandPlan) { b.ActorKind = authorization.SubjectServiceAccount }},
		{"empty investigation", func(b *identity.CommandBinding, _ *CommandPlan) { b.RecordID = "" }},
		{"standard retention", func(_ *identity.CommandBinding, p *CommandPlan) { p.Audits[0].RetentionClass = "standard" }},
		{"wrong action", func(_ *identity.CommandBinding, p *CommandPlan) { p.Audits[0].EventType = "identity.audit.search" }},
		{"wrong event index", func(_ *identity.CommandBinding, p *CommandPlan) { p.Audits[0].EventIndex = 1 }},
		{"foreign digest", func(_ *identity.CommandBinding, p *CommandPlan) { p.Audits[0].BindingDigest[0] ^= 0x80 }},
		{"second event", func(_ *identity.CommandBinding, p *CommandPlan) { p.Audits = append(p.Audits, p.Audits[0]) }},
		{"lifecycle effect", func(_ *identity.CommandBinding, p *CommandPlan) {
			p.Lifecycle = &LifecyclePlan{EventType: "identity.user.update.v1", BeforeVersion: 1, AfterVersion: 2}
		}},
		{"wrong subject", func(_ *identity.CommandBinding, p *CommandPlan) { p.SubjectType = "user" }},
		{"wrong owner", func(_ *identity.CommandBinding, p *CommandPlan) {
			p.Feature.Contributor.ContractID = "identity.other_audit"
		}},
	} {
		t.Run(variant.name, func(t *testing.T) {
			alteredBinding, alteredPlan := auditExportPlanFixture(t)
			variant.edit(&alteredBinding, &alteredPlan)
			if candidate, err := encodeFeaturePlan(alteredBinding, fingerprint, alteredPlan); err == nil || len(candidate) != 0 {
				t.Fatal("invalid export command acquired a retained plan")
			}
		})
	}
}

func TestAuditExportPlanConstructorUsesOnlyOriginalProtectedEvent(t *testing.T) {
	binding, want := auditExportPlanFixture(t)
	got, err := AuditExportPlan(binding, 17, want.Contributors)
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("constructor did not form the exact retained plan: %v", err)
	}
	got.Contributors[0] = ContributorDescriptor{}
	if want.Contributors[0] == (ContributorDescriptor{}) {
		t.Fatal("construction retained ownership of caller input")
	}
	binding.ActorID = "other-investigator"
	if _, err := AuditExportPlan(binding, 17, want.Contributors); err == nil {
		t.Fatal("changed investigator acquired export plan")
	}
	binding, _ = auditExportPlanFixture(t)
	if _, err := AuditExportPlan(binding, 0, want.Contributors); err == nil {
		t.Fatal("unversioned retention acquired export plan")
	}
}

func TestAuditExportCoordinatorAdmitsTheClosedProtectedDigest(t *testing.T) {
	binding, plan := auditExportPlanFixture(t)
	c, _, _ := coordinatorFixture(t)
	domain := &auditPolicyAdmissionDomain{registryContributor{c.registry.state.entries[0].descriptor}}
	final := &auditExportAdmissionTestFinal{&auditExportAdmissionTestParticipant{&auditPolicyAdmissionCombined{&auditPolicyAdmissionExecution{&auditPolicyAdmissionDeclaration{*plan.Feature}}}}}
	registry, err := NewContributorRegistry([]Contributor{domain, final})
	if err != nil {
		t.Fatal(err)
	}
	c.registry = registry
	plan.Contributors = registry.Descriptors()
	command, err := identity.NewFeatureCommand(identity.FeatureCommandSpec{Binding: binding, Operation: plan.Feature.Operation})
	if err != nil {
		t.Fatal(err)
	}
	if prepared, err := c.PrepareCommandPlan(binding, command, plan); err != nil || prepared.Digest == ([32]byte{}) {
		t.Fatal("coordinator rejected the export-specific protected binding digest", err)
	}
}

type auditExportAdmissionTestParticipant struct{ *auditPolicyAdmissionCombined }

func (*auditExportAdmissionTestParticipant) ValidateFeatureCommand(command identity.Command, p CommandPlan) error {
	spec, ok := command.Feature()
	if !ok || !auditExportSelected(p.Feature) || spec.Operation != p.Feature.Operation {
		return invalidPlan()
	}
	return nil
}

type auditExportAdmissionTestFinal struct {
	*auditExportAdmissionTestParticipant
}

func (*auditExportAdmissionTestFinal) CheckFeatureCommit(context.Context, Work, identity.Command) error {
	panic("admission-only fixture must not run a commit callback")
}

func TestAuditExportPlanRequiresTheCommitCheckingAuditParticipant(t *testing.T) {
	binding, plan := auditExportPlanFixture(t)
	command, err := identity.NewFeatureCommand(identity.FeatureCommandSpec{Binding: binding, Operation: plan.Feature.Operation})
	if err != nil {
		t.Fatal(err)
	}
	phase := &auditExportAdmissionTestParticipant{&auditPolicyAdmissionCombined{&auditPolicyAdmissionExecution{&auditPolicyAdmissionDeclaration{*plan.Feature}}}}
	if err := validateFeatureCommand(phase, command, plan); err == nil {
		t.Fatal("an export contributor without the final protected custody check was admitted")
	}
	if err := validateFeatureCommand(&auditExportAdmissionTestFinal{phase}, command, plan); err != nil {
		t.Fatal("the exact combined checking Audit participant was denied", err)
	}
}
