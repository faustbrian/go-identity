package postgres

import (
	"bytes"
	"crypto/sha256"
	"testing"

	"github.com/faustbrian/go-audit"
	identity "github.com/faustbrian/go-identity"
)

func ssoDomainEvidencePlanFixture(t *testing.T) (identity.CommandBinding, CommandPlan) {
	t.Helper()
	b, p := emailVerificationPlanFixture(t)
	op := ssoDomainEvidenceOperation()
	b.OperationID, b.SchemaID, b.RecordID = op.OperationID, op.SchemaID, "original-organization"
	b.ActorID = identity.ActorID(b.UserID)
	p.Feature.Operation = op
	p.Feature.Contributor = ContributorDescriptor{Owner: "organization/postgres", ContractID: "organization.membership", Version: 1}
	p.Contributors[3] = p.Feature.Contributor
	p.SubjectType = "organization"
	p.Audits[0].EventType = "identity.organization.verify_domain"
	p.Lifecycle = &LifecyclePlan{EventType: "domain_claim.verified.v1", BeforeVersion: 2, AfterVersion: 3}
	p.Capability.Purpose = "identity.sso.domain-verify"
	p.Audits[0].BindingDigest = securityAuditScopeDigest(b, &op, p.SubjectType, b.RecordID, audit.ActorHuman, "identity-feature-audit-binding-v1")
	return b, p
}

func TestSSODomainEvidenceConsumptionPreservesOriginalPlanAndLegacyProfile(t *testing.T) {
	b, p := ssoDomainEvidencePlanFixture(t)
	fp := [32]byte{1}
	wire, err := encodeFeaturePlan(b, fp, p)
	if err != nil {
		t.Fatal("selected Organization proof cannot enlist original native one-use grant", err)
	}
	restored, err := decodeFeaturePlan(b, fp, wire)
	if err != nil || restored.Capability == nil || *restored.Capability != *p.Capability || restored.Digest != sha256.Sum256(wire) {
		t.Fatal("selected proof plan lost exact original capability custody", err)
	}
	again, err := encodeFeaturePlan(b, fp, restored)
	if err != nil || !bytes.Equal(again, wire) {
		t.Fatal("selected proof plan did not retain canonical bytes", err)
	}
	legacy := p
	legacy.Capability = nil
	legacy.Contributors = legacy.Contributors[:len(legacy.Contributors)-1]
	old, err := encodeFeaturePlan(b, fp, legacy)
	if err != nil {
		t.Fatal("selected profile captured legacy generation-free declaration", err)
	}
	decoded, err := decodeFeaturePlan(b, fp, old)
	if err != nil || decoded.Capability != nil || decoded.Lifecycle == nil || *decoded.Lifecycle != *legacy.Lifecycle {
		t.Fatal("legacy declaration was reinterpreted as selected native use", err)
	}
}

func TestSSODomainEvidenceConsumptionRejectsBroaderDeclaration(t *testing.T) {
	for _, mutate := range []func(*CommandPlan){
		func(p *CommandPlan) { p.Capability.Purpose = "identity.organization.domain.evidence.apply" },
		func(p *CommandPlan) { p.Capability.MaxUses = 2 },
		func(p *CommandPlan) { p.CommandCounters = nil },
		func(p *CommandPlan) { p.SubjectType = "sso_domain_challenge" },
		func(p *CommandPlan) { p.Lifecycle.AfterVersion++ },
		func(p *CommandPlan) { p.Audits[0].EventType = "identity.sso.issue_domain_challenge" },
		func(p *CommandPlan) { p.Feature.Contributor.ContractID = "sso.domain-challenge" },
		func(p *CommandPlan) { p.CapabilityIssuance = issuanceTestPlan() },
	} {
		b, p := ssoDomainEvidencePlanFixture(t)
		mutate(&p)
		if _, err := encodeFeaturePlan(b, [32]byte{1}, p); err == nil {
			t.Fatal("selected proof declaration admitted a different effect or authority")
		}
	}
}
