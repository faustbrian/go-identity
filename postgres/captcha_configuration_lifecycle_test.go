package postgres

import (
	"testing"

	"github.com/faustbrian/go-audit"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

type configurationPlanOutbox struct{ siteRecoveryPlanPhases }

func TestCaptchaConfigurationAdmissionUsesOnlyServiceRecordSubject(t *testing.T) {
	q := identity.RecoveryQuery{CommandID: "AQEBAQEBAQEBAQEBAQEBAQ", TenantID: "AgICAgICAgICAgICAgICAg", ActorID: "AwMDAwMDAwMDAwMDAwMDAw", ActorKind: authorization.SubjectServiceAccount, RecordID: "BAQEBAQEBAQEBAQEBAQEBA", OperationID: identity.CaptchaSiteConfigurationChangeOperation().OperationID}
	if !validQuerySubject(q) {
		t.Fatal("native config service subject has no admission/recovery resource")
	}
	q.UserID = "BAQEBAQEBAQEBAQEBAQEBA"
	if validQuerySubject(q) {
		t.Fatal("human subject substituted for native site")
	}
	q.UserID = ""
	q.ActorKind = authorization.SubjectUser
	if validQuerySubject(q) {
		t.Fatal("human actor substituted for native site publisher")
	}
}

func (*configurationPlanOutbox) CanonicalCaptchaConfigurationLifecycleSchema() identity.LifecycleEventSchemaV1 {
	return identity.LifecycleCaptchaConfigurationChangedV1
}

func TestCaptchaConfigurationPlanRequiresOriginalIDAndExactAdapter(t *testing.T) {
	c, command, p := sitePlanFixture(t, false)
	reg := CaptchaSiteConfigurationChangeRegistration()
	s, _ := command.Feature()
	s.Operation = reg.Operation
	s.Binding.OperationID, s.Binding.SchemaID = reg.Operation.OperationID, reg.Operation.SchemaID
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
	p.Contributors = r.Descriptors()
	p.Feature = &reg
	p.Lifecycle.EventType = string(identity.LifecycleCaptchaConfigurationChangedV1)
	p.Audits[0].EventType = reg.Operation.OperationID
	p.Audits[0].BindingDigest = securityAuditScopeDigest(s.Binding, &reg.Operation, "captcha_site", s.Binding.RecordID, audit.ActorService, "identity-feature-audit-binding-v1")
	if _, err := c.PrepareCommandPlan(s.Binding, command, p); err == nil {
		t.Fatal("configuration command admitted legacy lifecycle fallback")
	}
	entries[2] = &configurationPlanOutbox{*legacy}
	r, err = NewContributorRegistry(entries)
	if err != nil {
		t.Fatal(err)
	}
	c.registry = r
	p.Contributors = r.Descriptors()
	prepared, err := c.PrepareCommandPlan(s.Binding, command, p)
	if err != nil {
		t.Fatal("canonical configuration plan", err)
	}
	wire, err := encodeFeaturePlan(s.Binding, [32]byte{1}, prepared)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := decodeFeaturePlan(s.Binding, [32]byte{1}, wire)
	if err != nil || parsed.Lifecycle == nil || *parsed.Lifecycle != *p.Lifecycle {
		t.Fatal("original config event lost in durable codec", err)
	}
}
