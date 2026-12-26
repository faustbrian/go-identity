package postgres

import (
	"testing"

	capabilitypkg "github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
)

func TestResetCompletionDeclarationRetentionIsOptIn(t *testing.T) {
	plan := CommandPlan{Feature: &FeatureRegistration{Operation: credentialResetOperation()}, Capability: &CapabilityPlan{}}
	if !resetAuthenticationPreparation(plan) || preparationRetainsDeclaration(plan) {
		t.Fatal("fixture is not a reset completion declaration")
	}
	if (&Coordinator{}).preparationRetainsDeclaration(plan) {
		t.Fatal("a reset completion retained its declaration without the opt-in")
	}
	if !(&Coordinator{retainResetCompletionDeclarations: true}).preparationRetainsDeclaration(plan) {
		t.Fatal("the opt-in did not retain the reset completion declaration")
	}
	// A phone reset plan missing its OTP and risk evidence is not a reset
	// completion declaration, so the opt-in leaves it alone.
	partial := CommandPlan{Feature: &FeatureRegistration{Operation: phonePasswordResetOperation()}, Capability: &CapabilityPlan{}}
	if (&Coordinator{retainResetCompletionDeclarations: true}).preparationRetainsDeclaration(partial) {
		t.Fatal("the opt-in retained a declaration outside the closed reset plans")
	}
}

// Each native reset completion's declaration, as password/postgres
// resetServiceAuditDeclaration builds it plus its consumption plans, passes
// the closed validator; any added field or changed contract does not.
func TestValidCredentialResetPreparationAcceptsEachNativeDeclaration(t *testing.T) {
	c, base, _ := resetPlanFixture(t)
	spec, _ := c.PasswordResetFeature()
	base.CommandCounters = nil
	base.Contributors = append(base.Contributors[:4:4], base.Contributors[5])
	base.Audits = []AuditPlan{{EventType: "", SchemaVersion: 1, Required: true, RequiredRecordCount: 1, MaxRecordBytes: 16384, MaxAggregateBytes: 16384,
		RetentionPolicyVersion: 1, RetentionClass: "protected", BindingDigest: [32]byte{7}}}
	consume := &OTPAttemptPlan{Mode: OTPConsume}
	for name, row := range map[string]struct {
		operation identity.FeatureOperation
		purpose   string
		otp       *OTPAttemptPlan
		risk      *RiskEvidencePlan
	}{
		"email link": {credentialResetOperation(), "identity.password.reset-complete", nil, nil},
		"email OTP":  {identity.OTPPasswordResetOperation(), "identity.otp.password-reset", consume, nil},
		"phone": {phonePasswordResetOperation(), "identity.phone.password-reset-complete", consume,
			&RiskEvidencePlan{Purpose: "phone-password-reset-complete", Phase: "phone-reset-completion"}},
	} {
		binding := spec.Binding
		binding.OperationID, binding.SchemaID, binding.SchemaVersion = row.operation.OperationID, row.operation.SchemaID, row.operation.SchemaVersion
		plan := base
		feature := *base.Feature
		feature.Operation = row.operation
		plan.Feature = &feature
		capability := *base.Capability
		capability.Purpose = capabilitypkg.Purpose(row.purpose)
		plan.Capability = &capability
		plan.OTP, plan.RiskEvidence = row.otp, row.risk
		plan.Audits = []AuditPlan{base.Audits[0]}
		plan.Audits[0].EventType = row.operation.OperationID
		if !validCredentialResetPreparation(binding, plan) {
			t.Fatal(name, "native reset declaration was refused")
		}
		for change, mutate := range map[string]func(*CommandPlan){
			"counters": func(p *CommandPlan) {
				p.CommandCounters = &CommandCounterPlan{PolicyVersion: 1, Fingerprint: [32]byte{5}}
			},
			"delivery":   func(p *CommandPlan) { p.Delivery = deliveryTestPlan() },
			"lifecycle":  func(p *CommandPlan) { lifecycle := *p.Lifecycle; lifecycle.AfterVersion++; p.Lifecycle = &lifecycle },
			"audit":      func(p *CommandPlan) { p.Audits = []AuditPlan{p.Audits[0]}; p.Audits[0].RetentionClass = "standard" },
			"contractor": func(p *CommandPlan) { f := *p.Feature; f.Contributor.Version++; p.Feature = &f },
		} {
			changed := plan
			mutate(&changed)
			if validCredentialResetPreparation(binding, changed) {
				t.Fatal(name, change, "an altered reset declaration was admitted")
			}
		}
	}
}
