package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	authority "github.com/faustbrian/go-authorization/v3/postgres"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
)

// Structural scope, plan, audit and denial fixtures only, not genuine cookie,
// authorization, journal, PostgreSQL capture or successful native Work evidence.
func recoveryIssueCapturePhaseFixture(t *testing.T) *adminMFARecoveryIssueApprovalCapturePhase {
	t.Helper()
	intent := recoveryIssueActorIntentFixture(t)
	i := intent.Spec()
	op := adminMFARecoveryIssueApprovalCaptureRegistration().Operation
	binding := identity.CommandBinding{CommandID: "AAAAAAAAAAAAAAAAAAAABQ", TenantID: i.TenantID, UserID: i.UserID,
		ActorID: i.ApproverID, ActorKind: authorization.SubjectUser, OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: 1,
		PolicyID: "recovery-policy", PolicyVersion: 3, RecordID: "AAAAAAAAAAAAAAAAAAAABQ", CorrelationID: "AAAAAAAAAAAAAAAAAAAABQ"}
	owner := &AdminMFARecoveryIssueApprovalCapture{config: AdminMFARecoveryIssueApprovalCaptureConfig{PolicyID: binding.PolicyID, PolicyVersion: binding.PolicyVersion, AuditRetentionVersion: 1}}
	now := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	capture := mfapg.AdminMFARecoveryIssueApprovalCaptureIntent{Intent: intent,
		Approver:      identity.User{TenantID: i.TenantID, ID: identity.UserID(i.ApproverID), Status: identity.StatusActive, Version: 4},
		Authorization: kernel.UserAuthorizationAdmission{Scope: authority.AuthorityScope{TenantID: authorization.TenantID(i.TenantID), SubjectID: authorization.SubjectID(i.ApproverID), PolicyNamespace: "identity"}, Version: 5}, ValidUntil: now.Add(time.Minute)}
	actorField, err := mfapg.AdminMFARecoveryIssueActorIntentField(intent)
	if err != nil {
		t.Fatal(err)
	}
	captureField, err := mfapg.AdminMFARecoveryIssueApprovalCaptureField(binding, capture)
	if err != nil {
		t.Fatal(err)
	}
	command, err := identity.NewFeatureCommand(identity.FeatureCommandSpec{Binding: binding, Operation: op, Fields: []identity.FeatureField{actorField, captureField}})
	if err != nil {
		t.Fatal(err)
	}
	p := &adminMFARecoveryIssueApprovalCapturePhase{owner: owner, intent: intent, capture: capture, binding: binding, command: command, caller: owner.caller(intent)}
	p.audit, err = p.auditPlan(now)
	if err != nil {
		t.Fatal(err)
	}
	reg, life := adminMFARecoveryIssueApprovalCaptureRegistration(), adminMFARecoveryIssueApprovalCaptureLifecycle()
	p.plan = kernel.CommandPlan{Feature: &reg, SubjectType: adminMFARecoveryIssueApprovalSubject, Lifecycle: &life, Audits: []kernel.AuditPlan{p.audit}}
	return p
}

func TestAdminMFARecoveryIssueCapturePhaseRejectsChangedOpaqueCommandAndPlan(t *testing.T) {
	p := recoveryIssueCapturePhaseFixture(t)
	if err := p.ValidateFeatureCommand(p.command, p.plan); err != nil {
		t.Fatal(err)
	}
	spec, _ := p.command.Feature()
	reconstructed, err := identity.NewFeatureCommand(spec)
	if err != nil {
		t.Fatal(err)
	}
	if p.ValidateFeatureCommand(reconstructed, p.plan) == nil {
		t.Fatal("reconstructed command replaced original opaque capture")
	}
	for name, mutate := range map[string]func(*kernel.CommandPlan){
		"subject": func(plan *kernel.CommandPlan) { plan.SubjectType = "mfa_reset_approval" },
		"lifecycle": func(plan *kernel.CommandPlan) {
			life := *plan.Lifecycle
			life.EventType = "factor.reset_approval_recorded.v1"
			plan.Lifecycle = &life
		},
		"event index": func(plan *kernel.CommandPlan) { life := *plan.Lifecycle; life.EventIndex++; plan.Lifecycle = &life },
		"version": func(plan *kernel.CommandPlan) {
			life := *plan.Lifecycle
			life.BeforeVersion = 1
			life.AfterVersion = 2
			plan.Lifecycle = &life
		},
		"registration": func(plan *kernel.CommandPlan) {
			reg := *plan.Feature
			reg.Operation.SchemaID = "mfa-admin-reset-approval"
			plan.Feature = &reg
		},
		"audit": func(plan *kernel.CommandPlan) { plan.Audits = nil },
	} {
		t.Run(name, func(t *testing.T) {
			changed := p.plan
			mutate(&changed)
			if p.ValidateFeatureCommand(p.command, changed) == nil {
				t.Fatal("foreign capture profile selected")
			}
		})
	}
	wire, err := json.Marshal(spec.Fields)
	if err != nil {
		t.Fatal(err)
	}
	for _, sensitive := range []string{p.intent.Spec().Reason, string(p.intent.Spec().IdentifierID)} {
		if strings.Contains(string(wire), sensitive) {
			t.Fatal("raw reason/channel leaked into capture fields")
		}
	}
}

func TestAdminMFARecoveryIssueCaptureCallerBindsApproverAndProtectedTarget(t *testing.T) {
	p := recoveryIssueCapturePhaseFixture(t)
	caller, i := p.owner.caller(p.intent), p.intent.Spec()
	if caller.Validate() != nil || caller.PolicyRevision != authorization.Revision(p.binding.PolicyVersion) || caller.Request.Action != authorization.Action(adminMFARecoveryIssueApprovalAction) ||
		caller.Request.Subject.Kind != authorization.SubjectUser || caller.Request.Subject.ID != authorization.SubjectID(i.ApproverID) ||
		caller.Request.Resource.Type != "identity.user" || caller.Request.Resource.ID != authorization.ResourceID(i.UserID) {
		t.Fatal("target authorization lost exact approver/target/action/revision")
	}
	if strings.Contains(fmt.Sprintf("%v", caller.Request.Attributes), i.Reason) {
		t.Fatal("reason leaked into local policy attributes")
	}
}

func TestAdminMFARecoveryIssueCaptureCannotFabricateLocatorFromJournalOnly(t *testing.T) {
	p := recoveryIssueCapturePhaseFixture(t)
	feature := identity.FeatureReceipt{Operation: adminMFARecoveryIssueApprovalCaptureRegistration().Operation, AfterVersion: 1}
	result := identity.CommandResult{Binding: p.binding, Outcome: identity.CommitOutcomeCommitted, AuditEventID: "capture-audit", Feature: &feature}
	if err := result.Validate(); err != nil {
		t.Fatal("fixture committed receipt invalid", err)
	}
	// This receipt is structural only; the native reader has no pool. It must
	// deny rather than derive an accepted locator solely from the receipt.
	if ref, err := p.committedReference(context.Background(), nil, result); err == nil || ref != (mfa.AdminMFARecoveryIssueApprovalReference{}) {
		t.Fatal("journal-only result fabricated native locator")
	}
	for _, outcome := range []identity.CommitOutcome{identity.CommitOutcomeInvalid, identity.CommitOutcomeUnknown, identity.CommitOutcomeConflict, identity.CommitOutcomeInProgress, identity.CommitOutcomeNotCommitted, identity.CommitOutcome(255)} {
		result.Outcome = outcome
		if ref, err := p.committedReference(context.Background(), nil, result); err == nil || ref != (mfa.AdminMFARecoveryIssueApprovalReference{}) {
			t.Fatal("noncommitted result fabricated capture locator")
		}
	}
}

func TestAdminMFARecoveryIssueCaptureZeroCustodyAndRecoveryWorkDeny(t *testing.T) {
	p := recoveryIssueCapturePhaseFixture(t)
	if _, err := p.ApplyFeature(context.Background(), kernel.Work{}, p.command); err == nil {
		t.Fatal("zero actor/Work captured approval")
	}
	if err := p.CheckFeatureCommit(context.Background(), kernel.Work{}, p.command); err == nil {
		t.Fatal("zero Work passed capture commit check")
	}
	if status, err := p.RecoverParticipant(context.Background(), kernel.RecoveryWork{}); err == nil || status != kernel.RecoveryUnknown {
		t.Fatal("zero recovery Work fabricated noncommit")
	}
	var service *AdminMFARecoveryIssueApprovalCapture
	if ref, err := service.Capture(context.Background(), session.GetRequest{}, session.CSRFToken{}, identity.IdempotencyKey{}, p.intent); err == nil || ref != (mfa.AdminMFARecoveryIssueApprovalReference{}) {
		t.Fatal("zero service/cookie/key captured approval")
	}
	for _, value := range []any{p.owner, p.owner.config} {
		if data, err := json.Marshal(value); !errors.Is(err, session.ErrSecretSerialization) || len(data) != 0 {
			t.Fatal("capture service/config allowed implicit export")
		}
		if !strings.Contains(fmt.Sprintf("%v %+v %#v", value, value, value), "redacted") {
			t.Fatal("capture service/config omitted fixed redaction")
		}
	}
}
