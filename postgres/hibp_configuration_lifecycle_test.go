package postgres

import (
	"testing"

	"github.com/faustbrian/go-audit"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

type hibpConfigurationPlanOutbox struct{ siteRecoveryPlanPhases }

func (*hibpConfigurationPlanOutbox) CanonicalHIBPConfigurationLifecycleSchema() identity.LifecycleEventSchemaV1 {
	return identity.LifecycleHIBPConfigurationChangedV1
}

func TestHIBPConfigurationAdmissionUsesOnlyExactServiceRecord(t *testing.T) {
	q := identity.RecoveryQuery{CommandID: "AQEBAQEBAQEBAQEBAQEBAQ", TenantID: "AgICAgICAgICAgICAgICAg", ActorID: "AwMDAwMDAwMDAwMDAwMDAw", ActorKind: authorization.SubjectServiceAccount, RecordID: "BAQEBAQEBAQEBAQEBAQEBA", OperationID: identity.HIBPConfigurationChangeOperation().OperationID}
	if !validQuerySubject(q) {
		t.Fatal("native reset service subject has no exact admission/recovery resource")
	}
	q.UserID = "BAQEBAQEBAQEBAQEBAQEBA"
	if validQuerySubject(q) {
		t.Fatal("human subject substituted for native HIBP profile")
	}
	q.UserID = ""
	q.ActorKind = authorization.SubjectUser
	if validQuerySubject(q) {
		t.Fatal("human actor substituted for native HIBP operator")
	}
}

func TestHIBPConfigurationPlanRequiresOriginalIDAndExactAdapter(t *testing.T) {
	c, command, p := sitePlanFixture(t, false)
	reg := HIBPConfigurationChangeRegistration()
	s, _ := command.Feature()
	s.Operation = reg.Operation
	s.Binding.OperationID, s.Binding.SchemaID = reg.Operation.OperationID, reg.Operation.SchemaID
	for i := range s.Fields {
		if s.Fields[i].Name == "site.event-id" {
			s.Fields[i].Name = "hibp.event-id"
		}
	}
	command, err := identity.NewFeatureCommand(s)
	if err != nil {
		t.Fatal(err)
	}
	owner := &siteFeaturePlanProbe{featureRegistryContributor{descriptor: reg.Contributor, operations: []identity.FeatureOperation{reg.Operation}}}
	legacy := &siteRecoveryPlanPhases{registryContributor{c.registry.state.entries[2].descriptor}}
	entries := []Contributor{&siteRecoveryPlanPhases{registryContributor{c.registry.state.entries[0].descriptor}}, &siteRecoveryPlanPhases{registryContributor{c.registry.state.entries[1].descriptor}}, legacy, owner}
	r, err := NewContributorRegistry(entries)
	if err != nil {
		t.Fatal(err)
	}
	c.registry = r
	p.Contributors, p.Feature, p.SubjectType = r.Descriptors(), &reg, "hibp_configuration"
	p.Lifecycle.EventType = string(identity.LifecycleHIBPConfigurationChangedV1)
	p.Audits[0].EventType = reg.Operation.OperationID
	p.Audits[0].BindingDigest = securityAuditScopeDigest(s.Binding, &reg.Operation, "hibp_configuration", s.Binding.RecordID, audit.ActorService, "identity-feature-audit-binding-v1")
	if _, err := c.PrepareCommandPlan(s.Binding, command, p); err == nil {
		t.Fatal("HIBP configuration silently admitted legacy lifecycle fallback")
	}
	entries[2] = &hibpConfigurationPlanOutbox{*legacy}
	r, err = NewContributorRegistry(entries)
	if err != nil {
		t.Fatal(err)
	}
	c.registry = r
	p.Contributors = r.Descriptors()
	prepared, err := c.PrepareCommandPlan(s.Binding, command, p)
	if err != nil {
		t.Fatal("canonical HIBP configuration plan", err)
	}
	wire, err := encodeFeaturePlan(s.Binding, [32]byte{1}, prepared)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := decodeFeaturePlan(s.Binding, [32]byte{1}, wire)
	if err != nil || parsed.Lifecycle == nil || *parsed.Lifecycle != *p.Lifecycle {
		t.Fatal("original provider configuration event lost in durable codec", err)
	}
	p.Lifecycle.CanonicalEventID = ""
	if _, err := c.PrepareCommandPlan(s.Binding, command, p); err == nil {
		t.Fatal("unbound HIBP configuration event admitted")
	}
}
