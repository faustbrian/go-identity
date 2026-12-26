package postgres

import (
	"context"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
)

// These are canonical audit projection tests, not authenticated Work fixtures.
// The selected Reference consumer proves native provenance and persistence.
func TestAdminPasswordSetAuditRetainsOnlyOriginalBoundedReason(t *testing.T) {
	spec := featureCodecSpec()
	spec.Operation = identity.AdminPasswordSetOperation()
	spec.Binding.OperationID, spec.Binding.SchemaID = spec.Operation.OperationID, spec.Operation.SchemaID
	spec.Binding.ActorID = "administrator"
	reason := strings.Repeat("r", 1024)
	spec.Fields = []identity.FeatureField{
		{Name: "admin.reason", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: reason}},
		{Name: "admin.force-change", Value: identity.FeatureValue{Kind: identity.FeatureBool}},
		{Name: "admin.session-disposition", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: "revoke-all"}},
	}
	command, err := identity.NewFeatureAdminPasswordSetCommand(spec, "synthetic-audit-custody-hash")
	if err != nil {
		t.Fatal(err)
	}
	plan := &admittedKernelPlan{binding: spec.Binding, feature: &FeatureRegistration{Operation: spec.Operation}, subjectType: "credential", lifecycle: &LifecyclePlan{EventType: "password.changed.v1", BeforeVersion: 1, AfterVersion: 2}, audits: []AuditPlan{{EventType: spec.Operation.OperationID, RetentionClass: "protected"}}}
	records, selected, err := adminPasswordSetSuccessAudit(context.Background(), plan, command, time.Now().UTC())
	if err != nil || !selected || len(records) != 1 || records[0].Attributes()["admin.reason"] != AuditFreeTextReference || !validSecurityAuditRecord(records[0], "credential") {
		t.Fatal("the record did not carry the free-text reference instead of the reason", err)
	}
	// Without a free-text audit contributor the reference is refused.
	work := Work{state: &workState{binding: spec.Binding, feature: plan.feature, counterCommand: &command}}
	if validAdminPasswordSetStagedReason(work, AuditFreeTextReference) {
		t.Fatal("a reference staged without a free-text audit contributor")
	}
	if _, err := stagedAuditFreeText(work, records[0]); err == nil {
		t.Fatal("free text was released without a free-text audit contributor")
	}
	if validAdminPasswordSetAuditAttribute(records[0], "user", reason) {
		t.Fatal("reason broadened to another audit subject")
	}
	legacy := spec
	legacy.Fields = nil
	legacyCommand, err := identity.NewFeatureAdminPasswordSetCommand(legacy, "synthetic-audit-custody-hash")
	if err != nil {
		t.Fatal(err)
	}
	if _, selected, err := adminPasswordSetSuccessAudit(context.Background(), plan, legacyCommand, time.Now().UTC()); err != nil || selected {
		t.Fatal("legacy audit profile changed", err)
	}
	if _, selected, err := adminPasswordSetSuccessAudit(context.Background(), &admittedKernelPlan{}, command, time.Now().UTC()); err != nil || selected {
		t.Fatal("reason applied to another operation", err)
	}
}
