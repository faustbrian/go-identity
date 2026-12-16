//go:build integration

package postgres

import (
	"context"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
)

func recordPageAdvanceFixture(t *testing.T) (identity.FeatureCommandSpec, CommandPlan) {
	t.Helper()
	s := recordSubjectCodecSpec()
	s.Operation.OperationID = "identity.sso.directory-sync.advance-source-pass"
	s.Operation.SchemaID = "sso-directory-sync-source-pass-advance-v1"
	s.Binding.OperationID, s.Binding.SchemaID = s.Operation.OperationID, s.Operation.SchemaID
	_, plan := recordSubjectPlanFixture(t, s.Operation)
	previous := plan.Feature.Contributor
	plan.Feature.Contributor.ContractID = "sso.directory-sync-source-pass-advance"
	for i, contributor := range plan.Contributors {
		if contributor == previous {
			plan.Contributors[i] = plan.Feature.Contributor
		}
	}
	plan.Lifecycle.EventType = "directory_sync.source_pass_advanced.v1"
	return s, plan
}

func TestFeatureRecordPageAdvanceJournalPlanAndCommitFence(t *testing.T) {
	s, plan := recordPageAdvanceFixture(t)
	command := featureCodecCommand(t, s)
	claim, err := prepareClaim(command, [32]byte{1})
	if err != nil {
		t.Fatal(err)
	}
	binding, operation, err := decodeObservedScope(claim.safeFields)
	if err != nil || binding != s.Binding || operation == nil || *operation != s.Operation {
		t.Fatal("page claim lost exact record scope", err)
	}
	wire, err := encodeFeaturePlan(s.Binding, [32]byte{1}, plan)
	if err != nil {
		t.Fatal("page plan rejected", err)
	}
	historical, err := decodeFeaturePlan(s.Binding, [32]byte{1}, wire)
	if err != nil || historical.Feature == nil || *historical.Feature != *plan.Feature {
		t.Fatal("page plan lost registration", err)
	}
	receipt := identity.CommandResult{Binding: s.Binding, Outcome: identity.CommitOutcomeCommitted, AuditEventID: "page-audit", Feature: &identity.FeatureReceipt{Operation: s.Operation, BeforeVersion: 1, AfterVersion: 2}}
	wire, err = encodeJournalResult(claim, receipt)
	if err != nil {
		t.Fatal(err)
	}
	got, err := decodeJournalResult(claim, wire)
	if err != nil || got.Binding != s.Binding || got.Feature == nil || *got.Feature != *receipt.Feature {
		t.Fatal("page receipt lost exact record", err)
	}
	if err := validateFeatureCommand(&scopeFeatureParticipant{}, command, plan); err == nil {
		t.Fatal("page without commit authority fence admitted")
	}
	if err := validateFeatureCommand(&recordSubjectCommitParticipant{}, command, plan); err != nil {
		t.Fatal("page with commit authority fence rejected", err)
	}
	plan.Lifecycle.EventType = "directory_sync.source_pass_finished.v1"
	if _, err := encodeFeaturePlan(s.Binding, [32]byte{1}, plan); err == nil {
		t.Fatal("nonterminal page accepted finish lifecycle")
	}
}

func TestFeatureRecordPageAdvanceLifecycleAndAuditTargetGeneration(t *testing.T) {
	s, plan := recordPageAdvanceFixture(t)
	w, _, ap := auditFixture(t)
	w.state.binding, w.state.subjectType, w.state.feature = s.Binding, plan.SubjectType, plan.Feature
	if err := bindLifecyclePlan(w, plan.Lifecycle); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	record, err := securityMutationAudit(context.Background(), s.Binding, 1, 2, now, "committed", s.Binding.OperationID, plan.SubjectType, s.Binding.RecordID, "standard", true)
	if err != nil {
		t.Fatal(err)
	}
	ap.EventType, ap.RetentionClass = s.Binding.OperationID, "standard"
	ap.BindingDigest, err = FeatureAuditBindingDigest(s.Binding, s.Operation, plan.SubjectType, record)
	if err != nil {
		t.Fatal("page audit rejected", err)
	}
	if err := bindAuditPlans(w, []AuditPlan{ap}); err != nil {
		t.Fatal(err)
	}
	if err := w.StageAudit(0, record); err != nil {
		t.Fatal(err)
	}
	if err := w.StageLifecycle(0, now); err != nil {
		t.Fatal(err)
	}
	events, err := w.StagedLifecycle()
	if err != nil || len(events) != 1 {
		t.Fatal("page lifecycle missing", err)
	}
	event := events[0]
	if event.EventType != plan.Lifecycle.EventType || event.UserID != "" || event.SubjectID != s.Binding.RecordID || event.SubjectType != plan.SubjectType || event.BeforeVersion != 1 || event.AfterVersion != 2 {
		t.Fatal("page lifecycle substituted subject or transition")
	}
}

func TestFeatureRecordPageAdvanceObservationRequiresExactGeneration(t *testing.T) {
	s, _ := recordPageAdvanceFixture(t)
	q, caller := queryInputs(s.Binding)
	caller.Request.Resource = authorization.Resource{Type: "sso.directory-sync-generation", ID: authorization.ResourceID(s.Binding.RecordID)}
	policy := &CommandQueryPolicy{Clock: clock.System{}, PolicyVersion: 9, Authorization: queryDecision(func(context.Context, authorization.DecisionContext) (authorization.Decision, error) {
		return authorization.Decision{Outcome: authorization.Allow, Revision: 9}, nil
	})}
	for _, admission := range []bool{false, true} {
		if allowed, err := authorizeCommandObservation(context.Background(), q, caller, policy, admission); err != nil || !allowed {
			t.Fatal("exact generation observation rejected", err)
		}
		wrong := caller.Clone()
		wrong.Request.Resource.Type = "identity.user"
		if allowed, _ := authorizeCommandObservation(context.Background(), q, wrong, policy, admission); allowed {
			t.Fatal("user resource acquired page observation")
		}
		wrong = caller.Clone()
		wrong.Request.Resource.ID = "other-generation"
		if allowed, _ := authorizeCommandObservation(context.Background(), q, wrong, policy, admission); allowed {
			t.Fatal("other generation acquired page observation")
		}
	}
}
