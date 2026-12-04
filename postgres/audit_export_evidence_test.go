package postgres

import (
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-audit"
	identity "github.com/faustbrian/go-identity"
)

func TestAuditExportEvidenceContainsOnlyBoundedProtectedFacts(t *testing.T) {
	binding, plan := auditExportPlanFixture(t)
	id, err := identity.NewSubjectID()
	if err != nil {
		t.Fatal(err)
	}
	safeDigest := strings.Repeat("12ab", 16)
	evidence := AuditExportEvidence{AuditID: identity.AuditID(id), Reason: strings.Repeat("r", 512), QueryProjectionDigest: safeDigest, RecordCount: 2, ByteCount: 120}
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	record, err := buildAuditExportAudit(t.Context(), binding, now, audit.OutcomeSucceeded, evidence)
	if err != nil || record.ID() != string(id) || record.ReasonCode() != evidence.Reason || !record.Changes().NoChange() {
		t.Fatal("export output was not bound to exact protected evidence", err)
	}
	attrs := record.Attributes()
	if len(attrs) != 6 || attrs["identity.profile"] != "identity.security.v1" || attrs["command.id"] != string(binding.CommandID) || attrs["retention.class"] != "protected" ||
		attrs["query_projection_digest"] != safeDigest || attrs["result_count"] != "2" || attrs["result_bytes"] != "120" {
		t.Fatal("export audit carried a non-export field or lost exact bounded custody")
	}
	digest, err := FeatureAuditBindingDigest(binding, plan.Feature.Operation, plan.SubjectType, record)
	if err != nil || digest != plan.Audits[0].BindingDigest {
		t.Fatal("staged audit digest does not match the retained coordinator plan", err)
	}
	changed := binding
	changed.RecordID = "other-investigation"
	if _, err := FeatureAuditBindingDigest(changed, plan.Feature.Operation, plan.SubjectType, record); err == nil {
		t.Fatal("export audit was accepted for another investigation")
	}
	for _, edit := range []func(*AuditExportEvidence){
		func(e *AuditExportEvidence) { e.Reason += "x" },
		func(e *AuditExportEvidence) { e.QueryProjectionDigest = strings.ToUpper(safeDigest) },
		func(e *AuditExportEvidence) { e.RecordCount = 10001 },
		func(e *AuditExportEvidence) { e.ByteCount = 64<<20 + 1 },
	} {
		bad := evidence
		edit(&bad)
		if candidate, err := buildAuditExportAudit(t.Context(), binding, now, audit.OutcomeSucceeded, bad); err == nil || candidate.ID() != "" {
			t.Fatal("invalid export evidence produced a durable audit record")
		}
	}
}

func TestAuditExportEvidenceIsBoundToOneApplyingParticipant(t *testing.T) {
	binding, plan := auditExportPlanFixture(t)
	id, err := identity.NewSubjectID()
	if err != nil {
		t.Fatal(err)
	}
	owner := &auditPolicyAdmissionCombined{&auditPolicyAdmissionExecution{&auditPolicyAdmissionDeclaration{*plan.Feature}}}
	other := &auditPolicyAdmissionCombined{&auditPolicyAdmissionExecution{&auditPolicyAdmissionDeclaration{*plan.Feature}}}
	makeWork := func(applying bool) Work {
		return Work{state: &workState{ctx: t.Context(), binding: binding, feature: plan.Feature, featureInvocation: owner, featureApplying: applying}}
	}
	evidence := AuditExportEvidence{AuditID: identity.AuditID(id), Reason: "reviewed", QueryProjectionDigest: strings.Repeat("12ab", 16)}
	w := makeWork(true)
	if err := w.RecordAuditExportEvidence(other, evidence); err == nil || w.state.auditExportEvidence != nil {
		t.Fatal("equivalent descriptor substituted for the exact invocation", err)
	}
	offPhase := makeWork(false)
	if err := offPhase.RecordAuditExportEvidence(owner, evidence); err == nil || offPhase.state.auditExportEvidence != nil {
		t.Fatal("unbound Work phase supplied successful export evidence", err)
	}
	if err := w.RecordAuditExportEvidence(owner, evidence); err != nil || w.state.auditExportEvidence == nil || *w.state.auditExportEvidence != evidence || w.state.audits != nil {
		t.Fatal("bounded projection did not retain only provisional evidence", err)
	}
	changed := evidence
	changed.Reason = "another-reason"
	if err := w.RecordAuditExportEvidence(owner, changed); err == nil || *w.state.auditExportEvidence != evidence {
		t.Fatal("duplicate contribution replaced the original evidence", err)
	}
}
