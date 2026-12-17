//go:build integration

package postgres

import (
	"context"
	"crypto/sha256"
	"errors"
	"reflect"
	"strconv"
	"sync"
	"testing"

	"github.com/faustbrian/go-audit"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	database "github.com/faustbrian/go-postgres"
)

type recoveryIssueRollbackDecision func(context.Context, authorization.DecisionContext) (authorization.Decision, error)

func (f recoveryIssueRollbackDecision) Decide(ctx context.Context, caller authorization.DecisionContext) (authorization.Decision, error) {
	return f(ctx, caller)
}

// Reuses the actual already-issued predecessor and current actor cookies. The
// successor requires a new independent Capture, never a seeded approval or
// reuse of the first command's already-reserved approval.
func testAdminMFARecoveryIssueSuccessorAndRollback(t *testing.T, ctx context.Context, pool *database.Pool, executor *AdminMFARecoveryIssueExecutor, config AdminMFARecoveryIssueConfig, intent mfa.AdminMFARecoveryIssueIntent, predecessorApproval mfa.AdminMFARecoveryIssueApprovalReference, predecessor identity.CommandResult, predecessorKey identity.IdempotencyKey, administratorRequest session.GetRequest, administratorCSRF session.CSRFToken, approverRequest session.GetRequest, approverCSRF session.CSRFToken) {
	t.Helper()
	if predecessor.Validate() != nil || predecessor.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("real previously committed native issue required")
	}
	key := func(value string) identity.IdempotencyKey {
		t.Helper()
		out, err := identity.NewIdempotencyKey([]byte(value))
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	s := intent.Spec()
	approval, err := executor.capture.Capture(ctx, approverRequest, approverCSRF, key("native-successor-independent-approval"), intent)
	if err != nil || approval.Validate() != nil || approval == predecessorApproval {
		t.Fatal("successor independent native approval did not commit", err)
	}
	// This snapshot includes the predecessor's original delivery/capability,
	// both approval reservations and actor/target state. It excludes only the
	// new attempt's permitted durable counter charge and classified denial audit.
	snapshot := func() [32]byte {
		t.Helper()
		var wire string
		if err := pool.Raw().QueryRow(ctx, `SELECT jsonb_build_object(
'capabilities',(SELECT jsonb_agg(to_jsonb(c) ORDER BY capability_id) FROM public.capability_identity_one_use c WHERE tenant_id=$1 AND subject_id=$2 AND purpose='identity.mfa.admin-account-recovery'),
'deliveries',(SELECT jsonb_agg(to_jsonb(d) ORDER BY effect_id) FROM identity.delivery_intents d WHERE tenant_id=$1 AND subject_id=$2 AND purpose='identity.admin.mfa-recovery-issue'),
'approvals',(SELECT jsonb_agg(to_jsonb(a) ORDER BY approval_id) FROM identity_mfa.admin_recovery_issue_approvals a WHERE tenant_id=$1 AND user_id=$2),
'factors',(SELECT jsonb_agg(to_jsonb(a) ORDER BY user_id) FROM identity_mfa.factor_authorities a WHERE tenant_id=$1),
'sessions',(SELECT jsonb_agg(to_jsonb(a) ORDER BY session_id) FROM session_store.sessions a WHERE tenant_id=$1),
'families',(SELECT jsonb_agg(to_jsonb(a) ORDER BY family_id) FROM session_store.families a WHERE tenant_id=$1),
'events',(SELECT jsonb_agg(to_jsonb(b) ORDER BY command_id) FROM public.identity_outbox_bindings b WHERE tenant_id=$1))::text`, string(s.TenantID), string(s.UserID)).Scan(&wire); err != nil {
			t.Fatal("snapshot native successor effects", err)
		}
		return sha256.Sum256([]byte(wire))
	}
	before := snapshot()
	var mu sync.Mutex
	var administratorChecks, approverChecks int
	var finalDenied bool
	var deniedCommand identity.CommandID
	cfg := executor.capture.config
	base := cfg.RequestKeys.Policy.Authorization
	policy := recoveryIssueRollbackDecision(func(call context.Context, caller authorization.DecisionContext) (authorization.Decision, error) {
		decision, err := base.Decide(call, caller)
		if err != nil || decision.Outcome != authorization.Allow || decision.Revision != authorization.Revision(cfg.PolicyVersion) {
			return decision, err
		}
		r := caller.Request
		_, observation := r.Resource.Attributes["identity.command.id"]
		if observation || r.Resource.Type != "identity.user" || r.Resource.ID != authorization.ResourceID(s.UserID) || r.Tenant != authorization.TenantID(s.TenantID) || r.Subject.Kind != authorization.SubjectUser {
			return decision, nil
		}
		mu.Lock()
		defer mu.Unlock()
		if r.Action == adminMFARecoveryIssueApprovalAction && r.Subject.ID == authorization.SubjectID(s.ApproverID) {
			approverChecks++
		}
		if r.Action != adminMFARecoveryIssueAction || r.Subject.ID != authorization.SubjectID(s.AdministratorID) {
			return decision, nil
		}
		administratorChecks++
		// Issue checks direct policy first. The gated preparation invokes
		// AdmitFeaturePreparation twice: in startFeaturePreparation and then
		// markAdmittedPreparation. Apply checks it fourth before StageDelivery;
		// CheckFeatureCommit checks it fifth after
		// stageDomainCommit persisted grant/supersession, delivery, audit/outbox
		// and provisional journal state. Observation/admission scopes above
		// cannot increment this direct-policy sequence.
		if administratorChecks == 2 {
			deniedCommand = identity.CommandID(caller.CorrelationID)
		}
		if administratorChecks == 5 && deniedCommand != "" && caller.CorrelationID == string(deniedCommand) && approverChecks == 4 {
			finalDenied = true
			decision.Outcome = authorization.Deny
		}
		return decision, nil
	})
	query := kernel.CommandQueryPolicy{Authorization: policy, Clock: cfg.RequestKeys.Policy.Clock, PolicyVersion: cfg.PolicyVersion}
	cfg.RequestKeys.Policy = query
	cfg.Coordinator.QueryPolicy, cfg.Coordinator.AdmissionPolicy = &query, &query
	denyingCapture, err := NewAdminMFARecoveryIssueApprovalCapture(pool, cfg)
	if err != nil {
		t.Fatal(err)
	}
	denyingExecutor, err := NewAdminMFARecoveryIssueExecutor(denyingCapture, config)
	if err != nil {
		t.Fatal(err)
	}
	denied, err := denyingExecutor.Issue(ctx, administratorRequest, administratorCSRF, key("native-successor-final-policy-denial"), intent, approval, "192.0.2.13")
	var forbidden identity.ForbiddenError
	if !errors.As(err, &forbidden) || denied.Validate() != nil || denied.Outcome != identity.CommitOutcomeNotCommitted {
		t.Fatal("late policy denial did not produce known noncommit", err)
	}
	mu.Lock()
	reachedFinal := finalDenied && administratorChecks == 5 && approverChecks == 4 && deniedCommand != "" && denied.Binding.CommandID == deniedCommand
	mu.Unlock()
	if !reachedFinal || snapshot() != before {
		t.Fatal("late denial did not reach native final commit or failed to roll back predecessor, delivery and approval effects")
	}
	var journal string
	var grants, deliveries, reservations, events, charges, dimensions, audits, deniedAudits int
	if err := pool.Raw().QueryRow(ctx, `SELECT
(SELECT state FROM identity.commands WHERE tenant_id=$1 AND command_id=$2 AND purpose='identity.admin.mfa-recovery-issue'),
(SELECT count(*) FROM public.capability_identity_one_use WHERE origin_command_id=$3),
(SELECT count(*) FROM identity.delivery_intents WHERE tenant_id=$1 AND command_id=$2),
(SELECT count(*) FROM identity_mfa.admin_recovery_issue_approvals WHERE tenant_id=$1 AND reserved_command_id=$2),
(SELECT count(*) FROM public.identity_outbox_bindings WHERE command_id=$2),
(SELECT count(*) FROM m13_issue_risk.counter_charges WHERE command_id=$2 AND allowed),
(SELECT count(*) FROM m13_issue_risk.counter_snapshots WHERE command_id=$2),
(SELECT count(*) FROM audit.identity_command_bindings WHERE command_id=$2),
(SELECT count(*) FROM audit.identity_command_bindings b JOIN audit.records a ON a.record_id=b.event_id
WHERE b.tenant_id=$1 AND b.command_id=$2 AND b.event_index=0 AND a.tenant_id=$1 AND a.action='identity.admin.mfa-recovery-issue' AND a.outcome=$4
AND a.subject_type='factor' AND a.subject_id=$5 AND a.actor_id=$6 AND a.correlation_id=$3
AND convert_from(a.canonical_record,'UTF8')::jsonb->>'reason_code'='not_authorized'
AND convert_from(a.canonical_record,'UTF8')::jsonb#>>'{changes,no_change}'='true'
AND convert_from(a.canonical_record,'UTF8')::jsonb#>>'{attributes,aggregate.before_version}'=$7
AND convert_from(a.canonical_record,'UTF8')::jsonb#>>'{attributes,aggregate.after_version}'=$7)`, string(s.TenantID), mustCommandBytes(t, deniedCommand), string(deniedCommand), int16(audit.OutcomeDenied), string(s.UserID), string(s.AdministratorID), strconv.FormatUint(s.ResetFactorAuthorityVersion, 10)).Scan(&journal, &grants, &deliveries, &reservations, &events, &charges, &dimensions, &audits, &deniedAudits); err != nil || journal != "aborted" || grants != 0 || deliveries != 0 || reservations != 0 || events != 0 || charges != 1 || dimensions != 4 || audits != 1 || deniedAudits != 1 {
		t.Fatal("aborted issue retained domain effects or lost its native attempt/denial evidence", err)
	}

	// Rollback leaves this exact independently captured approval usable. A new
	// request key now commits the real successor through the normal Issue path.
	successorKey := key("native-approved-successor-issue")
	successor, err := executor.Issue(ctx, administratorRequest, administratorCSRF, successorKey, intent, approval, "192.0.2.13")
	if err != nil || successor.Validate() != nil || successor.Outcome != identity.CommitOutcomeCommitted || successor.Binding.CommandID == predecessor.Binding.CommandID || successor.Binding.CommandID == deniedCommand {
		t.Fatal("separately approved native successor did not commit", err)
	}
	var oldID, newID, superseded string
	var pending, bound bool
	if err := pool.Raw().QueryRow(ctx, `SELECT old.capability_id,fresh.capability_id,old.superseded_by_command_id,
fresh.superseded_by_command_id IS NULL AND fresh.state='issued' AND fresh.uses=0,
a.reserved_command_id=$4,
(SELECT count(*) FROM identity.delivery_intents WHERE tenant_id=$1 AND command_id=$4 AND state='planned' AND ciphertext IS NOT NULL AND NOT no_op),
(SELECT count(*) FROM audit.identity_command_bindings WHERE command_id=$4),
(SELECT count(*) FROM public.identity_outbox_bindings WHERE command_id=$4),
(SELECT count(*) FROM m13_issue_risk.counter_charges WHERE command_id=$4 AND allowed)
FROM public.capability_identity_one_use old
JOIN public.capability_identity_one_use fresh ON fresh.tenant_id=old.tenant_id AND fresh.subject_id=old.subject_id AND fresh.purpose=old.purpose AND fresh.origin_command_id=$3
JOIN identity_mfa.admin_recovery_issue_approvals a ON a.tenant_id=old.tenant_id AND a.approval_id=$5
WHERE old.tenant_id=$1 AND old.origin_command_id=$2 AND old.purpose='identity.mfa.admin-account-recovery' AND old.uses=0`, string(s.TenantID), string(predecessor.Binding.CommandID), string(successor.Binding.CommandID), mustCommandBytes(t, successor.Binding.CommandID), mustCommandBytes(t, approval.ID())).Scan(&oldID, &newID, &superseded, &pending, &bound, &deliveries, &audits, &events, &charges); err != nil || oldID == "" || newID == "" || oldID == newID || superseded != string(successor.Binding.CommandID) || !pending || !bound || deliveries != 1 || audits != 1 || events != 1 || charges != 1 {
		t.Fatal("native successor split predecessor supersession, approval, delivery, audit or risk", err)
	}
	final := snapshot()
	rebuilt, err := NewAdminMFARecoveryIssueExecutor(executor.capture, config)
	if err != nil {
		t.Fatal(err)
	}
	for _, replay := range []struct {
		key      identity.IdempotencyKey
		approval mfa.AdminMFARecoveryIssueApprovalReference
		result   identity.CommandResult
	}{{predecessorKey, predecessorApproval, predecessor}, {successorKey, approval, successor}} {
		result, err := rebuilt.Issue(ctx, administratorRequest, administratorCSRF, replay.key, intent, replay.approval, "192.0.2.13")
		if err != nil || !reflect.DeepEqual(result, replay.result) || snapshot() != final {
			t.Fatal("historical or successor replay renewed capability, delivery or approval", err)
		}
	}
}
