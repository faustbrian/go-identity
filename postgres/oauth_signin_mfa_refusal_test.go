package postgres

import (
	"context"
	"testing"
	"time"

	"github.com/faustbrian/go-audit"
)

// The OAuth signin of a verified user with enrolled factors ends through the
// ordinary denied refusal terminal, but its audit says step_up_required, not
// not_authorized, and it never claims a successful signin or a change.
func TestOAuthSigninMFARefusalAuditIsDistinguishable(t *testing.T) {
	b, p := oauthSigninConsumptionPlanFixture(t)
	plan := &admittedKernelPlan{binding: b, feature: p.Feature, lifecycle: p.Lifecycle, audits: p.Audits, subjectType: p.SubjectType}
	at := time.Unix(1700000000, 0).UTC()
	records, err := featureMutationAudits(context.Background(), plan, at, "mfa-required")
	if err != nil || len(records) != 1 {
		t.Fatal("mfa-required audit unavailable", err)
	}
	r := records[0]
	if r.Outcome() != audit.OutcomeDenied || r.ReasonCode() != "step_up_required" || !r.Changes().NoChange() || r.Attributes()["aggregate.before_version"] != r.Attributes()["aggregate.after_version"] {
		t.Fatal("mfa-required signin audited as a failure, a success or a change", r.ReasonCode())
	}
	if !validFeatureSecurityAuditRecord(r, p.SubjectType, nil) {
		t.Fatal("staging refuses the step_up_required refusal audit")
	}
	denied, err := featureMutationAudits(context.Background(), plan, at, "denied")
	if err != nil || len(denied) != 1 || denied[0].ReasonCode() != "not_authorized" {
		t.Fatal("ordinary refusal lost its reason", err)
	}
	if err := (&Coordinator{}).auditProviderPreparationRefusal(context.Background(), Work{}, plan, "committed"); err == nil {
		t.Fatal("refusal staged a success audit")
	}
	other, otherPlan := magicLinkConsumptionPlanFixture(t)
	foreign := &admittedKernelPlan{binding: other, feature: otherPlan.Feature, lifecycle: otherPlan.Lifecycle, audits: otherPlan.Audits, subjectType: otherPlan.SubjectType}
	if _, err := featureMutationAudits(context.Background(), foreign, at, "mfa-required"); err == nil {
		t.Fatal("another operation borrowed the step_up_required reason")
	}
	if err := (&Coordinator{}).auditProviderPreparationRefusal(context.Background(), Work{}, foreign, "mfa-required"); err == nil {
		t.Fatal("another refusal staged the step_up_required reason")
	}
	if _, err := securityMutationAudit(context.Background(), other, 0, 0, at, "mfa-required", other.OperationID, "authentication_attempt", other.AnonymousFlowID, "protected", true); err == nil {
		t.Fatal("generic mutation audit borrowed step_up_required")
	}
}
