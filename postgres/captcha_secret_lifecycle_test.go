package postgres

import (
	"testing"

	"github.com/faustbrian/go-audit"
	identity "github.com/faustbrian/go-identity"
)

type secretPlanOutbox struct{ siteRecoveryPlanPhases }

func (*secretPlanOutbox) CanonicalCaptchaSecretLifecycleSchema() identity.LifecycleEventSchemaV1 {
	return identity.LifecycleCaptchaSecretRotatedV1
}

func TestCaptchaSecretPlanRequiresOriginalIDAndExactAdapter(t *testing.T) {
	c, command, p := sitePlanFixture(t, false)
	reg := CaptchaSiteSecretRotateRegistration()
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
	p.Lifecycle.EventType = string(identity.LifecycleCaptchaSecretRotatedV1)
	p.Audits[0].EventType = reg.Operation.OperationID
	p.Audits[0].BindingDigest = securityAuditScopeDigest(s.Binding, &reg.Operation, "captcha_site", s.Binding.RecordID, audit.ActorService, "identity-feature-audit-binding-v1")
	if _, err := c.PrepareCommandPlan(s.Binding, command, p); err == nil {
		t.Fatal("provider-secret profile admitted legacy lifecycle fallback")
	}
	entries[2] = &secretPlanOutbox{*legacy}
	r, err = NewContributorRegistry(entries)
	if err != nil {
		t.Fatal(err)
	}
	c.registry = r
	p.Contributors = r.Descriptors()
	prepared, err := c.PrepareCommandPlan(s.Binding, command, p)
	if err != nil {
		t.Fatal(err)
	}
	wire, err := encodeFeaturePlan(s.Binding, [32]byte{1}, prepared)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := decodeFeaturePlan(s.Binding, [32]byte{1}, wire)
	if err != nil || parsed.Lifecycle == nil || *parsed.Lifecycle != *p.Lifecycle {
		t.Fatal("original secret event lost in durable codec", err)
	}
}
