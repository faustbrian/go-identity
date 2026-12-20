package postgres

import (
	"context"
	"github.com/faustbrian/go-audit"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

type siteFeaturePlanProbe struct{ featureRegistryContributor }

func (*siteFeaturePlanProbe) ValidateFeatureCommand(identity.Command, CommandPlan) error { return nil }
func (*siteFeaturePlanProbe) ApplyFeature(context.Context, Work, identity.Command) (identity.FeatureReceipt, error) {
	return identity.FeatureReceipt{}, invalidWork()
}
func (*siteFeaturePlanProbe) CheckFeatureCommit(context.Context, Work, identity.Command) error {
	return invalidWork()
}
func (*siteFeaturePlanProbe) RecoverParticipant(context.Context, RecoveryWork) (RecoveryStatus, error) {
	return RecoveryUnknown, invalidWork()
}

type siteRecoveryPlanPhases struct{ registryContributor }

func (*siteRecoveryPlanPhases) PersistAudits(context.Context, Work) error    { return nil }
func (*siteRecoveryPlanPhases) PersistLifecycle(context.Context, Work) error { return nil }
func (*siteRecoveryPlanPhases) RecoverParticipant(context.Context, RecoveryWork) (RecoveryStatus, error) {
	return RecoveryUnknown, invalidWork()
}

type siteCanonicalPlanOutbox struct{ siteRecoveryPlanPhases }

func (*siteCanonicalPlanOutbox) CanonicalCaptchaSiteLifecycleSchema() identity.LifecycleEventSchemaV1 {
	return identity.LifecycleCaptchaSiteDisabledV1
}

func sitePlanFixture(t *testing.T, canonical bool) (*Coordinator, identity.Command, CommandPlan) {
	t.Helper()
	c, _, p := featurePlanFixture(t)
	reg := CaptchaSiteDisableRegistration()
	owner := &siteFeaturePlanProbe{featureRegistryContributor{descriptor: reg.Contributor, operations: []identity.FeatureOperation{reg.Operation}}}
	var outbox Contributor = &siteRecoveryPlanPhases{registryContributor{c.registry.state.entries[2].descriptor}}
	if canonical {
		outbox = &siteCanonicalPlanOutbox{siteRecoveryPlanPhases{registryContributor{outbox.Descriptor()}}}
	}
	r, err := NewContributorRegistry([]Contributor{&siteRecoveryPlanPhases{registryContributor{c.registry.state.entries[0].descriptor}}, &siteRecoveryPlanPhases{registryContributor{c.registry.state.entries[1].descriptor}}, outbox, owner})
	if err != nil {
		t.Fatal(err)
	}
	c.registry = r
	s := featureCodecSpec()
	s.Operation = reg.Operation
	s.Binding.OperationID, s.Binding.SchemaID, s.Binding.SchemaVersion = reg.Operation.OperationID, reg.Operation.SchemaID, 1
	s.Binding.UserID = ""
	s.Binding.AnonymousFlowID = ""
	s.Binding.ActorKind = authorization.SubjectServiceAccount
	s.Binding.ActorID = "AwMDAwMDAwMDAwMDAwMDAw"
	s.Binding.TenantID = "AgICAgICAgICAgICAgICAg"
	s.Binding.RecordID = "BAQEBAQEBAQEBAQEBAQEBA"
	s.Binding.CorrelationID = string(s.Binding.CommandID)
	event, _ := identity.NewLifecycleEventID()
	s.Fields = []identity.FeatureField{{Name: "site.event-id", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: string(event)}}}
	command, err := identity.NewFeatureCommand(s)
	if err != nil {
		t.Fatal(err)
	}
	p.Contributors = r.Descriptors()
	p.Feature = &reg
	p.SubjectType = "captcha_site"
	p.Audits[0].EventType = reg.Operation.OperationID
	p.Audits[0].RetentionClass = "protected"
	p.Audits[0].BindingDigest = securityAuditScopeDigest(s.Binding, &reg.Operation, "captcha_site", s.Binding.RecordID, audit.ActorService, "identity-feature-audit-binding-v1")
	p.Lifecycle = &LifecyclePlan{EventType: string(identity.LifecycleCaptchaSiteDisabledV1), BeforeVersion: 1, AfterVersion: 2, CanonicalEventID: event}
	return c, command, p
}

func TestCaptchaSitePlanRetainsOriginalEventAndRejectsLegacyDirectAdmission(t *testing.T) {
	c, command, p := sitePlanFixture(t, true)
	s, _ := command.Feature()
	if _, err := encodeFeaturePlan(s.Binding, [32]byte{1}, p); err != nil {
		t.Fatal("codec boundary", err)
	}
	prepared, err := c.PrepareCommandPlan(s.Binding, command, p)
	if err != nil {
		t.Fatal("selected direct admission", err)
	}
	claim, err := prepareClaim(command, [32]byte{1})
	if err != nil {
		t.Fatal(err)
	}
	fp := claimFingerprint(c.keys.retained[c.keys.current], claim.canonical)
	wire, err := encodeFeaturePlan(s.Binding, fp, prepared)
	if err != nil {
		t.Fatal(err)
	}
	got, err := decodeFeaturePlan(s.Binding, fp, wire)
	if err != nil || got.Lifecycle == nil || *got.Lifecycle != *p.Lifecycle {
		t.Fatal("original canonical site ID lost from retained plan", err)
	}
	legacy, command, p := sitePlanFixture(t, false)
	s, _ = command.Feature()
	if _, err = legacy.PrepareCommandPlan(s.Binding, command, p); err == nil {
		t.Fatal("direct Coordinator admitted legacy fallback for canonical site event")
	}
	p.Lifecycle.CanonicalEventID = ""
	if _, err = legacy.PrepareCommandPlan(s.Binding, command, p); err == nil {
		t.Fatal("canonical site command admitted missing original ID")
	}
}
