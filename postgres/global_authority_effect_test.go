package postgres

import (
	"context"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

func TestGlobalAuthorityPlanRequiresExactDeploymentEffects(t *testing.T) {
	binding := identity.CommandBinding{
		CommandID: "AQEBAQEBAQEBAQEBAQEBAQ", TenantID: "control-plane",
		ActorID: "operator-a", ActorKind: authorization.SubjectServiceAccount,
		OperationID: identity.GlobalAuthorityAdvanceOperation, SchemaID: identity.GlobalAuthorityAdvanceSchema,
		SchemaVersion: 1, PolicyID: "deployment-operator", PolicyVersion: 1, CorrelationID: "authority-change",
		RecordID: "deployment'\\opaque",
	}
	ctx := context.Background()
	now := time.Date(2026, 12, 3, 0, 0, 0, 0, time.UTC)
	record, err := securityMutationAudit(ctx, binding, 7, 8, now, "committed", binding.OperationID, "deployment_authority", binding.RecordID, "protected", false)
	if err != nil {
		t.Fatal("build exact deployment audit", err)
	}
	digest, err := AuditBindingDigest(binding, record)
	if err != nil || !validKernelAuditRecord(record) {
		t.Fatal("kernel audit discarded exact deployment scope", err)
	}
	lowered, err := securityMutationAudit(ctx, binding, 7, 8, now, "committed", binding.OperationID, "deployment_authority", binding.RecordID, "standard", false)
	if err != nil {
		t.Fatal("build audit with downgraded retention", err)
	}
	if _, err := AuditBindingDigest(binding, lowered); err == nil {
		t.Fatal("deployment mutation allowed retention downgrade")
	}
	other := binding
	other.RecordID = "other-deployment"
	if _, err := AuditBindingDigest(other, record); err == nil {
		t.Fatal("another deployment could reuse the original audit")
	}
	plan := CommandPlan{
		Contributors: []ContributorDescriptor{
			{Owner: "identity/postgres", ContractID: "identity.domain", Version: 1},
			{Owner: "audit/postgres", ContractID: "audit.records", Version: 1},
			{Owner: "outbox/postgres", ContractID: "identity.lifecycle", Version: 1},
		},
		Audits: []AuditPlan{{EventType: binding.OperationID, SchemaVersion: 1, BindingDigest: digest, RetentionPolicyVersion: 1,
			RequiredRecordCount: 1, MaxRecordBytes: 16384, MaxAggregateBytes: 16384, Required: true}},
	}
	key := [32]byte{1}
	for _, name := range []string{"authority.global_logged_out.v1", "authority.global_compromised.v1"} {
		plan.Lifecycle = &LifecyclePlan{EventType: name, BeforeVersion: 7, AfterVersion: 8}
		if _, err := KernelPlanDigest(binding, key, plan); err != nil {
			t.Fatalf("valid deployment transition %q was rejected: %v", name, err)
		}
	}
	plan.Lifecycle.EventType = "identity.updated.v1"
	if _, err := KernelPlanDigest(binding, key, plan); err == nil {
		t.Fatal("the global version could be advanced without its authority event")
	}
	plan.Lifecycle = nil
	plan.Contributors = plan.Contributors[:2]
	if _, err := KernelPlanDigest(binding, key, plan); err == nil {
		t.Fatal("the global advance was accepted without a lifecycle declaration")
	}
}
