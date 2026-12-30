package postgres

import (
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
	identitypostgres "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/risk"
)

// A missing or schema-less repository refuses every feature command, and a
// repository bound to a managed policy accepts an issue command only for
// that policy's tenant and digest key generation, each refused alone.
func TestRepositoryFeatureCommandRefusesUnownedScope(t *testing.T) {
	issue, key := evaluatedIssue(t, risk.PhoneResetInitiation)
	r, err := NewRepository(Config{Schema: "risk_store", PolicyVersion: 3, EvidenceKeys: []risk.EvidenceKey{key}, EnvelopeKeys: map[string][]byte{"wrapping_v1": wrappingKey(1)}, CurrentEnvelopeKey: "wrapping_v1"})
	if err != nil {
		t.Fatal(err)
	}
	cmd, err := MapIssue(issue, issueBinding(issue.Prepared()))
	if err != nil {
		t.Fatal(err)
	}
	plan := identitypostgres.CommandPlan{SubjectType: "risk_evidence", Feature: &identitypostgres.FeatureRegistration{Contributor: r.Descriptor(), Operation: IssueOperation()}, Lifecycle: &identitypostgres.LifecyclePlan{EventType: "risk.evidence_issued.v1", AfterVersion: 1}, Audits: []identitypostgres.AuditPlan{{EventType: "identity.risk.decide", SchemaVersion: 1, Required: true, RequiredRecordCount: 1, RetentionClass: "protected", RetentionPolicyVersion: 1}}}
	for name, repository := range map[string]*Repository{"a missing repository": nil, "a repository without a schema": {}} {
		if err := repository.ValidateFeatureCommand(cmd, plan); !errors.Is(err, risk.ErrInvalidEvidenceExecution) {
			t.Fatal("a feature command was accepted by", name, err)
		}
	}
	binding := issue.Prepared().Binding
	managed := func(tenant string, generation uint32) error {
		r.managedPolicy = &RiskPolicySelection{owner: &RiskPolicyChangeAuthority{config: RiskPolicyChangeConfig{TenantID: identity.TenantID(tenant), DigestKeyGeneration: generation}}}
		defer func() { r.managedPolicy = nil }()
		return r.ValidateFeatureCommand(cmd, plan)
	}
	if err := managed(binding.Tenant, binding.KeyVersion); err != nil {
		t.Fatal("the managed policy's own scope was refused", err)
	}
	for name, err := range map[string]error{
		"another tenant":         managed(binding.Tenant+"x", binding.KeyVersion),
		"another key generation": managed(binding.Tenant, binding.KeyVersion+1),
	} {
		if !errors.Is(err, risk.ErrInvalidEvidenceExecution) {
			t.Fatal("a managed policy accepted", name, err)
		}
	}
}
