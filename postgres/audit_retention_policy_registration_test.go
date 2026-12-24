package postgres

import (
	"bytes"
	"context"
	"reflect"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
)

// These contributors exercise pure native admission only. Execution methods
// deliberately panic: no test fixture can be mistaken for a policy mutation,
// audit persistence implementation or runtime recovery owner.
type auditPolicyAdmissionDeclaration struct{ registration FeatureRegistration }

func (p *auditPolicyAdmissionDeclaration) Descriptor() ContributorDescriptor {
	return p.registration.Contributor
}
func (p *auditPolicyAdmissionDeclaration) FeatureOperations() []identity.FeatureOperation {
	return []identity.FeatureOperation{p.registration.Operation}
}

type auditPolicyAdmissionExecution struct {
	*auditPolicyAdmissionDeclaration
}

func (p *auditPolicyAdmissionExecution) ValidateFeatureCommand(command identity.Command, plan CommandPlan) error {
	spec, ok := command.Feature()
	if !ok || spec.Operation != p.registration.Operation || len(spec.Fields) != 1 || spec.Fields[0].Name != "expected-version" || spec.Fields[0].Value.Kind != identity.FeatureUint64 || plan.Feature == nil || *plan.Feature != p.registration {
		return invalidPlan()
	}
	return nil
}
func (*auditPolicyAdmissionExecution) ApplyFeature(context.Context, Work, identity.Command) (identity.FeatureReceipt, error) {
	panic("admission-only fixture cannot mutate policy")
}
func (*auditPolicyAdmissionExecution) RecoverParticipant(context.Context, RecoveryWork) (RecoveryStatus, error) {
	panic("admission-only fixture cannot prove runtime recovery")
}

type auditPolicyAdmissionCombined struct{ *auditPolicyAdmissionExecution }

func (*auditPolicyAdmissionCombined) PersistAudits(context.Context, Work) error {
	panic("admission-only fixture cannot persist audit")
}

type auditPolicyAdmissionWithoutExecution struct {
	*auditPolicyAdmissionDeclaration
}

func (*auditPolicyAdmissionWithoutExecution) PersistAudits(context.Context, Work) error {
	panic("admission-only fixture cannot persist audit")
}

type auditPolicyAdmissionDomain struct{ registryContributor }

func (*auditPolicyAdmissionDomain) RecoverParticipant(context.Context, RecoveryWork) (RecoveryStatus, error) {
	panic("admission-only fixture cannot prove domain recovery")
}

type auditPolicyAdmissionLifecycle struct{ registryContributor }

func (*auditPolicyAdmissionLifecycle) PersistLifecycle(context.Context, Work) error {
	panic("admission-only fixture cannot persist lifecycle")
}
func (*auditPolicyAdmissionLifecycle) RecoverParticipant(context.Context, RecoveryWork) (RecoveryStatus, error) {
	panic("admission-only fixture cannot prove lifecycle recovery")
}

func auditPolicyAdmissionFixture(t *testing.T) (*Coordinator, identity.Command, CommandPlan, *auditPolicyAdmissionCombined) {
	t.Helper()
	registration := AuditRetentionPolicyUpdateRegistration()
	want := FeatureRegistration{
		Contributor: ContributorDescriptor{Owner: "audit/postgres", ContractID: "identity.security_audit", Version: 1},
		Operation:   identity.FeatureOperation{Owner: "audit", OperationID: "identity.audit-retention.policy.update", SchemaID: "identity-audit-retention-policy-update-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired},
	}
	if registration != want {
		t.Fatalf("policy update registration = %#v, want %#v", registration, want)
	}
	return auditOwnedAdmissionFixture(t, registration, "audit_retention_policy", "deployment", "identity.audit_retention.policy_changed.v1", "identity.audit_retention.change_policy")
}

// auditOwnedAdmissionFixture builds one same-instance audit-retention plan for
// any closed profile: domain, the combined audit feature and lifecycle.
func auditOwnedAdmissionFixture(t *testing.T, registration FeatureRegistration, subject, record, lifecycleEvent, action string) (*Coordinator, identity.Command, CommandPlan, *auditPolicyAdmissionCombined) {
	t.Helper()
	combined := &auditPolicyAdmissionCombined{&auditPolicyAdmissionExecution{&auditPolicyAdmissionDeclaration{registration}}}
	c, _, _ := coordinatorFixture(t)
	domain := &auditPolicyAdmissionDomain{registryContributor{c.registry.state.entries[0].descriptor}}
	lifecycle := &auditPolicyAdmissionLifecycle{registryContributor{c.registry.state.entries[2].descriptor}}
	registry, err := NewContributorRegistry([]Contributor{domain, combined, lifecycle})
	if err != nil {
		t.Fatal(err)
	}
	c.registry = registry
	binding := codecBinding()
	binding.OperationID, binding.SchemaID, binding.SchemaVersion = registration.Operation.OperationID, registration.Operation.SchemaID, registration.Operation.SchemaVersion
	binding.RecordID = record
	command, err := identity.NewFeatureCommand(identity.FeatureCommandSpec{
		Binding: binding, Operation: registration.Operation,
		Fields: []identity.FeatureField{{Name: "expected-version", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: 17}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	seed, err := securityMutationAudit(t.Context(), binding, 17, 18, time.UnixMicro(1700000000000000).UTC(), "committed", action, subject, binding.RecordID, "protected", true)
	if err != nil {
		t.Fatal(err)
	}
	digest, err := FeatureAuditBindingDigest(binding, registration.Operation, subject, seed)
	if err != nil {
		t.Fatal(err)
	}
	plan := CommandPlan{
		Contributors: registry.Descriptors(), Feature: &registration, SubjectType: subject,
		Lifecycle: &LifecyclePlan{EventType: lifecycleEvent, BeforeVersion: 17, AfterVersion: 18},
		Audits:    []AuditPlan{{EventType: action, SchemaVersion: 1, BindingDigest: digest, RetentionPolicyVersion: 17, RequiredRecordCount: 1, MaxRecordBytes: 16384, MaxAggregateBytes: 16384, Required: true, RetentionClass: "protected"}},
	}
	return c, command, plan, combined
}

func TestAuditRetentionPolicySameInstanceAdmissionAndRoundTrip(t *testing.T) {
	for _, auditFirst := range []bool{false, true} {
		t.Run(map[bool]string{false: "domain first", true: "audit feature first"}[auditFirst], func(t *testing.T) {
			c, command, plan, combined := auditPolicyAdmissionFixture(t)
			if auditFirst {
				plan.Contributors[0], plan.Contributors[1] = plan.Contributors[1], plan.Contributors[0]
			}
			spec, _ := command.Feature()
			prepared, err := c.PrepareCommandPlan(spec.Binding, command, plan)
			if err != nil {
				t.Fatal("same-instance policy plan was not prepared", err)
			}
			selected, err := c.registry.selectFeatureOperation(*prepared.Feature)
			if err != nil || selected.contributor != combined || len(prepared.Contributors) != 3 {
				t.Fatal("feature and audit did not retain their single registered instance", err)
			}
			claim, err := prepareClaim(command, [32]byte{1})
			if err != nil {
				t.Fatal(err)
			}
			fingerprint := claimFingerprint([32]byte{1}, claim.canonical)
			wire, err := encodeFeaturePlan(spec.Binding, fingerprint, prepared)
			if err != nil {
				t.Fatal(err)
			}
			decoded, err := decodeFeaturePlan(spec.Binding, fingerprint, wire)
			if err != nil || !reflect.DeepEqual(decoded, prepared) {
				t.Fatalf("same-instance policy plan did not survive native decode: %v", err)
			}
			digest, err := FeaturePlanDigest(spec.Binding, fingerprint, decoded)
			if err != nil || digest != prepared.Digest {
				t.Fatal("decoded policy declaration lost its exact digest", err)
			}
			if _, err := c.PrepareCommandPlan(spec.Binding, command, decoded); err != nil {
				t.Fatal("decoded policy declaration cannot be prepared by its registry", err)
			}
			changed := bytes.Replace(wire, cborText("identity.audit_retention.change_policy"), cborText("identity.audit_retention.delete_records"), 1)
			if bytes.Equal(changed, wire) {
				t.Fatal("audit-action mutation was not applied")
			}
			if _, err := decodeFeaturePlan(spec.Binding, fingerprint, changed); err == nil {
				t.Fatal("decoded policy update admitted the wrong protected event")
			}
		})
	}
}

func TestAuditRetentionPolicyAdmissionRejectsMissingWrongAndExtraRoles(t *testing.T) {
	for _, test := range []struct {
		name   string
		mutate func(*CommandPlan)
	}{
		{"missing domain", func(p *CommandPlan) { p.Contributors = p.Contributors[1:] }},
		{"missing outbox", func(p *CommandPlan) { p.Contributors = p.Contributors[:2] }},
		{"missing audit feature", func(p *CommandPlan) { p.Contributors = []ContributorDescriptor{p.Contributors[0], p.Contributors[2]} }},
		{"wrong audit contract", func(p *CommandPlan) { p.Contributors[1].ContractID = "audit.other" }},
		{"wrong audit version", func(p *CommandPlan) { p.Contributors[1].Version++ }},
		{"wrong outbox contract", func(p *CommandPlan) { p.Contributors[2].ContractID = "outbox.other" }},
		{"extra audit owner", func(p *CommandPlan) {
			p.Contributors = append(p.Contributors, ContributorDescriptor{Owner: "audit/postgres", ContractID: "audit.extra", Version: 1})
		}},
		{"duplicate combined role", func(p *CommandPlan) { p.Contributors = append(p.Contributors, p.Contributors[1]) }},
		{"no lifecycle", func(p *CommandPlan) { p.Lifecycle = nil }},
		{"wrong lifecycle successor", func(p *CommandPlan) { p.Lifecycle.AfterVersion++ }},
		{"wrong lifecycle event", func(p *CommandPlan) { p.Lifecycle.EventType = "identity.audit_retention.legal_hold_created.v1" }},
		{"wrong subject", func(p *CommandPlan) { p.SubjectType = "audit_retention_legal_hold" }},
		{"missing protected event", func(p *CommandPlan) { p.Audits = nil }},
		{"wrong protected event", func(p *CommandPlan) { p.Audits[0].EventType = "identity.audit_retention.delete_records" }},
		{"ordinary retention", func(p *CommandPlan) { p.Audits[0].RetentionClass = "standard" }},
		{"optional audit", func(p *CommandPlan) { p.Audits[0].Required = false }},
		{"two audit slots", func(p *CommandPlan) { extra := p.Audits[0]; extra.EventIndex++; p.Audits = append(p.Audits, extra) }},
	} {
		t.Run(test.name, func(t *testing.T) {
			c, command, plan, _ := auditPolicyAdmissionFixture(t)
			spec, _ := command.Feature()
			test.mutate(&plan)
			if _, err := c.PrepareCommandPlan(spec.Binding, command, plan); err == nil {
				t.Fatal("invalid policy role/effect declaration was prepared")
			}
			if _, err := FeaturePlanDigest(spec.Binding, [32]byte{1}, plan); err == nil {
				t.Fatal("invalid policy role/effect declaration was digestible")
			}
		})
	}
}

func TestAuditRetentionPolicyRegistrationRejectsOtherTuples(t *testing.T) {
	for _, test := range []struct {
		name   string
		mutate func(*FeatureRegistration)
	}{
		{"owner", func(r *FeatureRegistration) { r.Operation.Owner = "audit/other" }},
		{"operation", func(r *FeatureRegistration) { r.Operation.OperationID = "identity.audit-retention.policy.other" }},
		{"schema", func(r *FeatureRegistration) { r.Operation.SchemaID = "audit-policy-other-v1" }},
		{"schema version", func(r *FeatureRegistration) { r.Operation.SchemaVersion++ }},
		{"no record", func(r *FeatureRegistration) { r.Operation.RecordRequirement = identity.FeatureRecordOmitted }},
		{"anonymous subject", func(r *FeatureRegistration) { r.Operation.SubjectRequirement = identity.FeatureSubjectAnonymousFlow }},
		{"record subject", func(r *FeatureRegistration) { r.Operation.SubjectRequirement = identity.FeatureSubjectRecord }},
		{"snapshot versions", func(r *FeatureRegistration) { r.Operation.VersionPolicy = identity.FeatureVersionSnapshotImport }},
		{"contributor owner", func(r *FeatureRegistration) { r.Contributor.Owner = "audit/other/postgres" }},
		{"contributor contract", func(r *FeatureRegistration) { r.Contributor.ContractID = "audit.other" }},
		{"contributor version", func(r *FeatureRegistration) { r.Contributor.Version++ }},
	} {
		t.Run(test.name, func(t *testing.T) {
			registration := AuditRetentionPolicyUpdateRegistration()
			test.mutate(&registration)
			phase := &auditPolicyAdmissionCombined{&auditPolicyAdmissionExecution{&auditPolicyAdmissionDeclaration{registration}}}
			if _, err := NewContributorRegistry([]Contributor{phase}); err == nil {
				t.Fatal("closed policy operation accepted an altered registration tuple")
			}
		})
	}
}

func TestAuditRetentionPolicyAdmissionRequiresBothNativeInterfaces(t *testing.T) {
	for _, missing := range []string{"audit persistence", "feature execution", "lifecycle persistence"} {
		t.Run(missing, func(t *testing.T) {
			c, command, plan, phase := auditPolicyAdmissionFixture(t)
			entries := []Contributor{c.registry.state.entries[0].contributor, phase, c.registry.state.entries[2].contributor}
			switch missing {
			case "audit persistence":
				entries[1] = phase.auditPolicyAdmissionExecution
			case "feature execution":
				entries[1] = &auditPolicyAdmissionWithoutExecution{phase.auditPolicyAdmissionDeclaration}
			case "lifecycle persistence":
				entries[2] = &registryContributor{plan.Contributors[2]}
			}
			registry, err := NewContributorRegistry(entries)
			if err != nil {
				t.Fatal(err)
			}
			c.registry = registry
			spec, _ := command.Feature()
			if _, err := c.PrepareCommandPlan(spec.Binding, command, plan); err == nil {
				t.Fatal("missing native phase was treated as execution authority")
			}
		})
	}
	c, _, _, phase := auditPolicyAdmissionFixture(t)
	if _, err := NewContributorRegistry([]Contributor{c.registry.state.entries[0].contributor, phase, phase, c.registry.state.entries[2].contributor}); err == nil {
		t.Fatal("one combined instance was registered twice")
	}
}

func TestAuditRetentionPolicyAdmissionDoesNotEnableGenericDualRole(t *testing.T) {
	c, _, plan, phase := auditPolicyAdmissionFixture(t)
	registration := phase.registration
	registration.Operation.OperationID = "audit.policy.generic"
	registration.Operation.SchemaID = "audit-policy-generic-v1"
	phase.registration = registration
	registry, err := NewContributorRegistry([]Contributor{c.registry.state.entries[0].contributor, phase, c.registry.state.entries[2].contributor})
	if err != nil {
		t.Fatal(err)
	}
	c.registry = registry
	plan.Feature = &registration
	plan.Contributors = registry.Descriptors()
	binding := codecBinding()
	binding.OperationID, binding.SchemaID, binding.RecordID = registration.Operation.OperationID, registration.Operation.SchemaID, "deployment"
	command := featureCodecCommand(t, identity.FeatureCommandSpec{Binding: binding, Operation: registration.Operation})
	if _, err := c.PrepareCommandPlan(binding, command, plan); err == nil {
		t.Fatal("generic audit feature borrowed the closed same-instance profile")
	}
	if _, err := FeaturePlanDigest(binding, [32]byte{1}, plan); err == nil {
		t.Fatal("generic audit feature became a three-contributor plan")
	}

	ordinary, ordinaryCommand, ordinaryPlan := featurePlanFixture(t)
	spec, _ := ordinaryCommand.Feature()
	prepared, err := ordinary.PrepareCommandPlan(spec.Binding, ordinaryCommand, ordinaryPlan)
	if err != nil || len(prepared.Contributors) != 4 {
		t.Fatal("ordinary four-contributor feature changed", err)
	}
	claim, err := prepareClaim(ordinaryCommand, [32]byte{1})
	if err != nil {
		t.Fatal(err)
	}
	fingerprint := claimFingerprint([32]byte{1}, claim.canonical)
	wire, err := encodeFeaturePlan(spec.Binding, fingerprint, prepared)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := decodeFeaturePlan(spec.Binding, fingerprint, wire)
	if err != nil || !reflect.DeepEqual(decoded, prepared) {
		t.Fatal("ordinary feature roundtrip changed", err)
	}
}
