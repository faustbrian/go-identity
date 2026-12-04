package reference

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

type exportAccessPolicy func(context.Context, authorization.DecisionContext) (authorization.Decision, error)

func (p exportAccessPolicy) Decide(ctx context.Context, d authorization.DecisionContext) (authorization.Decision, error) {
	return p(ctx, d)
}

func TestAuditExportAccessIntersectsRetainedAndCurrentGrants(t *testing.T) {
	t.Parallel()
	retained := time.Unix(1_800_000_000, 0).UTC()
	fromExport := retained.Add(time.Hour)
	now := fromExport.Add(time.Minute)
	var denyCurrentEvent, badRevision bool
	policy := exportAccessPolicy(func(_ context.Context, d authorization.DecisionContext) (authorization.Decision, error) {
		decision := authorization.Decision{Outcome: authorization.Allow, Revision: d.PolicyRevision}
		switch {
		case d.Request.Action == auditSearchAction && d.Request.Resource.ID == "actor.id" && d.Request.Environment.Time.Equal(retained):
			decision.Outcome = authorization.Deny
		case d.Request.Action == auditExportAction && d.Request.Resource.ID == "subject.id" && d.Request.Environment.Time.Equal(fromExport):
			decision.Outcome = authorization.Deny
		case d.Request.Resource.Type == "audit_event" && denyCurrentEvent && d.Request.Environment.Time.Equal(now):
			decision.Outcome = authorization.Deny
		}
		if badRevision {
			decision.Revision++
		}
		return decision, nil
	})
	export := auditReadAccess{owner: &auditInvestigation{clock: func() time.Time { return now }, config: AuditInvestigationConfiguration{
		Authorization: policy, PolicyVersion: 4,
	}}, action: auditExportAction, original: session.SessionSpec{TenantID: "tenant", UserID: "investigator"}}
	access := auditExportAccess{export: export, intent: auditInvestigationIntent{Operation: auditSearchAction, PolicyVersion: 4, AuthorizedAt: retained,
		Query: AuditSearchRequest{TenantID: "tenant", Projection: AuditProjectionSpec{Fields: []AuditFieldName{AuditActorID, AuditSubjectID, AuditResourceID}}}}, anchor: fromExport}

	grant, err := access.grant(t.Context(), "identity.example")
	if err != nil || grant != (auditSearchGrant{event: true, resource: true}) {
		t.Fatalf("intersection = %+v, %v", grant, err)
	}
	if err := access.requireDisclosed(t.Context(), map[string]auditSearchGrant{"identity.example": {event: true, resource: true}}); err != nil {
		t.Fatal(err)
	}
	var forbidden identity.ForbiddenError
	if err := access.requireDisclosed(t.Context(), map[string]auditSearchGrant{"identity.example": {event: true, actor: true}}); !errors.As(err, &forbidden) {
		t.Fatalf("previously disclosed field lost its authority: %v", err)
	}
	denyCurrentEvent = true
	if err := access.requireDisclosed(t.Context(), map[string]auditSearchGrant{"identity.example": {event: true}}); !errors.As(err, &forbidden) {
		t.Fatalf("previously disclosed event lost its authority: %v", err)
	}
	badRevision = true
	if _, err := access.grant(t.Context(), "identity.example"); err == nil {
		t.Fatal("mismatched policy revision provided export authority")
	}
}

func TestAuditExportAccessRequiresBothOriginalSelectionAndExactExportHandle(t *testing.T) {
	t.Parallel()
	now := time.Unix(1_800_000_000, 0).UTC()
	var denied authorization.ResourceID
	policy := exportAccessPolicy(func(_ context.Context, d authorization.DecisionContext) (authorization.Decision, error) {
		decision := authorization.Decision{Outcome: authorization.Allow, Revision: d.PolicyRevision}
		if d.Request.Resource.ID == denied {
			decision.Outcome = authorization.Deny
		}
		return decision, nil
	})
	export := auditReadAccess{owner: &auditInvestigation{clock: func() time.Time { return now }, config: AuditInvestigationConfiguration{
		Authorization: policy, PolicyVersion: 4,
	}}, action: auditExportAction, original: session.SessionSpec{TenantID: "tenant", UserID: "investigator"}}
	access := auditExportAccess{export: export, investigation: "investigation", intent: auditInvestigationIntent{
		Operation: auditSearchAction, PolicyVersion: 4, AuthorizedAt: now.Add(-time.Hour),
		Query: AuditSearchRequest{TenantID: "tenant", Predicates: AuditIndexedPredicates{ResourceIDs: []string{"only-this-resource"}}},
	}, anchor: now}
	if err := access.requireSelection(t.Context()); err != nil {
		t.Fatal(err)
	}
	var forbidden identity.ForbiddenError
	for _, target := range []authorization.ResourceID{"investigation", "only-this-resource"} {
		denied = target
		if err := access.requireSelection(t.Context()); !errors.As(err, &forbidden) {
			t.Fatalf("selection accepted without %s: %v", target, err)
		}
	}
}
