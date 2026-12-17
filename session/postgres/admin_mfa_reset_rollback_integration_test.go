//go:build integration

package postgres

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/faustbrian/go-audit"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
)

type resetRollbackDecision func(context.Context, authorization.DecisionContext) (authorization.Decision, error)

func (f resetRollbackDecision) Decide(ctx context.Context, caller authorization.DecisionContext) (authorization.Decision, error) {
	return f(ctx, caller)
}

// testAdminMFAResetCommitRollback borrows the genuine independently captured
// approval and current actors from testAdminMFAResetExecution. Call it after
// that fixture's early denials and before its allowed reset. It leaves the
// original capture unchanged so the subsequent allowed reset must still consume
// this exact approval once with its own request key and command.
func testAdminMFAResetCommitRollback(t *testing.T, ctx context.Context, pool *database.Pool, capture *AdminMFAResetApprovalCapture, cascade kernel.FactorResetCascadePolicy, request session.GetRequest, csrf session.CSRFToken, intent mfa.AdminMFAResetIntent, approval mfa.AdminMFAResetApprovalReference, recovery kernel.AdminMFAResetRecoveryChannel) {
	t.Helper()
	spec := intent.Spec()
	cfg := capture.config
	base := cfg.RequestKeys.Policy.Authorization
	var mu sync.Mutex
	var administratorChecks, approverChecks int
	var finalDenied bool
	var command identity.CommandID

	policy := resetRollbackDecision(func(call context.Context, caller authorization.DecisionContext) (authorization.Decision, error) {
		decision, err := base.Decide(call, caller)
		if err != nil || decision.Outcome != authorization.Allow || decision.Revision != authorization.Revision(cfg.PolicyVersion) {
			return decision, err
		}
		r := caller.Request
		_, observation := r.Resource.Attributes["identity.command.id"]
		if observation || r.Resource.Type != "identity.user" || r.Resource.ID != authorization.ResourceID(spec.UserID) ||
			r.Tenant != authorization.TenantID(spec.TenantID) || r.Subject.Kind != authorization.SubjectUser ||
			caller.PolicyRevision != authorization.Revision(cfg.PolicyVersion) {
			return decision, nil
		}
		mu.Lock()
		defer mu.Unlock()
		if r.Action == adminMFAResetApprovalAction && r.Subject.ID == authorization.SubjectID(spec.ApproverID) {
			approverChecks++
		}
		if r.Action != adminMFAResetAction || r.Subject.ID != authorization.SubjectID(spec.AdministratorID) {
			return decision, nil
		}
		administratorChecks++
		// Native Execute authorizes first, ApplyFeature authorizes second,
		// and CheckFeatureCommit authorizes third. Command observations carry
		// identity.command.id and request admission has a different resource.
		// The third direct call is therefore after real factor/session/cascade
		// staging, audit/outbox staging and provisional journal terminalization
		// (admin_mfa_reset_execution_work.go and postgres/domain.go).
		if administratorChecks == 2 {
			command = identity.CommandID(caller.CorrelationID)
		}
		if administratorChecks == 3 && command != "" && caller.CorrelationID == string(command) && approverChecks == 1 {
			finalDenied = true
			decision.Outcome = authorization.Deny
		}
		return decision, nil
	})
	query := kernel.CommandQueryPolicy{Authorization: policy, Clock: cfg.RequestKeys.Policy.Clock, PolicyVersion: cfg.PolicyVersion}
	cfg.RequestKeys.Policy = query
	cfg.Coordinator.QueryPolicy, cfg.Coordinator.AdmissionPolicy = &query, &query
	denyingCapture, err := NewAdminMFAResetApprovalCapture(pool, cfg)
	if err != nil {
		t.Fatal(err)
	}
	executor, err := NewAdminMFAResetExecutor(denyingCapture, cascade)
	if err != nil {
		t.Fatal(err)
	}

	schema := pgx.Identifier{cfg.Source.Repository.Schema}.Sanitize()
	snapshot := func() map[string][32]byte {
		t.Helper()
		var deniedCommand []byte
		if command != "" {
			deniedCommand = mustCommandBytes(t, command)
		}
		var encoded string
		if err := pool.Raw().QueryRow(ctx, `SELECT jsonb_build_object(
'authority',(SELECT jsonb_agg(to_jsonb(a) ORDER BY user_id) FROM identity_mfa.factor_authorities a WHERE tenant_id=$1),
'totp',(SELECT jsonb_agg(to_jsonb(f) ORDER BY user_id,factor_id) FROM identity_mfa.totp_factors f WHERE tenant_id=$1),
'recovery',(SELECT jsonb_agg(to_jsonb(r) ORDER BY user_id,set_id) FROM identity_mfa.recovery_sets r WHERE tenant_id=$1),
'codes',(SELECT jsonb_agg(to_jsonb(c) ORDER BY set_id,code_index) FROM identity_mfa.recovery_codes c WHERE tenant_id=$1),
'sessions.target',(SELECT jsonb_agg(to_jsonb(s) ORDER BY session_id) FROM `+schema+`.sessions s WHERE tenant_id=$1 AND user_id=$3),
'sessions.administrator',(SELECT jsonb_agg(to_jsonb(s) ORDER BY session_id) FROM `+schema+`.sessions s WHERE tenant_id=$1 AND user_id=$4),
'sessions.approver',(SELECT jsonb_agg(to_jsonb(s) ORDER BY session_id) FROM `+schema+`.sessions s WHERE tenant_id=$1 AND user_id=$5),
'sessions.other',(SELECT jsonb_agg(to_jsonb(s) ORDER BY session_id) FROM `+schema+`.sessions s WHERE tenant_id=$1 AND user_id NOT IN ($3,$4,$5)),
'families.target',(SELECT jsonb_agg(to_jsonb(f) ORDER BY family_id) FROM `+schema+`.families f WHERE tenant_id=$1 AND user_id=$3),
'families.administrator',(SELECT jsonb_agg(to_jsonb(f) ORDER BY family_id) FROM `+schema+`.families f WHERE tenant_id=$1 AND user_id=$4),
'families.approver',(SELECT jsonb_agg(to_jsonb(f) ORDER BY family_id) FROM `+schema+`.families f WHERE tenant_id=$1 AND user_id=$5),
'families.other',(SELECT jsonb_agg(to_jsonb(f) ORDER BY family_id) FROM `+schema+`.families f WHERE tenant_id=$1 AND user_id NOT IN ($3,$4,$5)),
'devices',(SELECT jsonb_agg(to_jsonb(d) ORDER BY to_jsonb(d)::text) FROM identity_mfa.trusted_devices d WHERE tenant_id=$1),
'approval',(SELECT to_jsonb(a) FROM identity_mfa.admin_reset_approvals a WHERE tenant_id=$1 AND approval_id=$2),
'cascades',(SELECT jsonb_agg(to_jsonb(c) ORDER BY cascade_id) FROM identity.status_cascades c WHERE tenant_id=$1),
'consumers',(SELECT jsonb_agg(to_jsonb(c) ORDER BY cascade_id,ordinal) FROM identity.status_consumers c WHERE tenant_id=$1),
'audits',(SELECT jsonb_agg(to_jsonb(b) ORDER BY tenant_id,command_id,event_index) FROM audit.identity_command_bindings b WHERE $6::bytea IS NULL OR command_id<>$6),
'audit-records',(SELECT jsonb_agg(to_jsonb(r) ORDER BY record_id) FROM audit.records r WHERE NOT EXISTS(SELECT 1 FROM audit.identity_command_bindings b WHERE b.event_id=r.record_id AND b.command_id=$6::bytea)),
'events',(SELECT count(*) FROM public.identity_outbox_bindings))::text`, string(spec.TenantID), mustCommandBytes(t, approval.ID()), string(spec.UserID), string(spec.AdministratorID), string(spec.ApproverID), deniedCommand).Scan(&encoded); err != nil {
			t.Fatal("read reset rollback invariant snapshot", err)
		}
		var buckets map[string]json.RawMessage
		if err := json.Unmarshal([]byte(encoded), &buckets); err != nil {
			t.Fatal("decode reset rollback invariant buckets")
		}
		digests := make(map[string][32]byte, len(buckets))
		for name, value := range buckets {
			digests[name] = sha256.Sum256(value)
		}
		return digests
	}
	assertOriginalUsable := func() {
		t.Helper()
		var unreserved, activeFactor, activeRecovery bool
		var currentSessions int
		if err := pool.Raw().QueryRow(ctx, `SELECT
(SELECT reserved_command_id IS NULL FROM identity_mfa.admin_reset_approvals WHERE tenant_id=$1 AND approval_id=$2),
(SELECT state=2 AND row_version=1 AND encrypted_secret IS NOT NULL FROM identity_mfa.totp_factors WHERE tenant_id=$1 AND user_id=$3 AND factor_id=$4),
EXISTS(SELECT 1 FROM identity_mfa.recovery_sets WHERE tenant_id=$1 AND user_id=$3 AND factor_id=$4 AND state=2 AND row_version=1),
(SELECT count(*) FROM `+schema+`.sessions WHERE tenant_id=$1 AND user_id=$3 AND state='active')`, string(spec.TenantID), mustCommandBytes(t, approval.ID()), string(spec.UserID), string(spec.FactorID)).Scan(&unreserved, &activeFactor, &activeRecovery, &currentSessions); err != nil || !unreserved || !activeFactor || !activeRecovery || currentSessions < 2 {
			t.Fatal("rollback must retain original approval, target TOTP/recovery and both candidate sessions", err)
		}
	}
	assertOriginalUsable()
	before := snapshot()
	key, err := identity.NewIdempotencyKey([]byte("native-reset-final-commit-denial"))
	if err != nil {
		t.Fatal(err)
	}
	result, err := executor.Execute(ctx, request, csrf, key, intent, approval, recovery)
	var forbidden identity.ForbiddenError
	if !errors.As(err, &forbidden) || result.Validate() != nil || result.Outcome != identity.CommitOutcomeNotCommitted || result.CommandID != command {
		t.Fatal("final current-policy denial did not produce a known failed reset", err)
	}
	mu.Lock()
	reachedFinal := finalDenied && administratorChecks == 3 && approverChecks == 1 && command != approval.ID()
	mu.Unlock()
	if !reachedFinal {
		t.Fatal("reset stopped before the exact native final-commit policy boundary")
	}
	assertOriginalUsable()
	after := snapshot()
	var changed []string
	for name, prior := range before {
		if current, present := after[name]; !present || current != prior {
			changed = append(changed, name)
		}
	}
	for name := range after {
		if _, present := before[name]; !present {
			changed = append(changed, name)
		}
	}
	if len(changed) != 0 {
		sort.Strings(changed)
		t.Error("final denial changed invariant buckets: " + strings.Join(changed, ", "))
	}
	// Abort first rolls back protected Work, then separately persists one
	// classified no-change denial audit and a NotCommitted journal receipt
	// (postgres/domain.go: Abort). Only that exact audit is excluded above;
	// every prior binding/record and every reset effect must remain unchanged.
	var reserved, audits, deniedAudits, events, cascades int
	var journal string
	if err := pool.Raw().QueryRow(ctx, `SELECT
(SELECT state FROM identity.commands WHERE tenant_id=$1 AND command_id=$2 AND purpose=$4),
(SELECT count(*) FROM identity_mfa.admin_reset_approvals WHERE tenant_id=$1 AND reserved_command_id=$2),
(SELECT count(*) FROM audit.identity_command_bindings WHERE command_id=$2),
(SELECT count(*) FROM audit.identity_command_bindings b JOIN audit.records r ON r.record_id=b.event_id
WHERE b.tenant_id=$1 AND b.command_id=$2 AND b.event_index=0 AND r.tenant_id=$1 AND r.action=$4 AND r.outcome=$5
AND r.subject_type='factor_authority' AND r.subject_id=$6 AND r.actor_id=$7 AND r.correlation_id=$3
AND convert_from(r.canonical_record,'UTF8')::jsonb->>'reason_code'='not_authorized'
AND convert_from(r.canonical_record,'UTF8')::jsonb#>>'{changes,no_change}'='true'
AND convert_from(r.canonical_record,'UTF8')::jsonb#>>'{attributes,aggregate.before_version}'=$8
AND convert_from(r.canonical_record,'UTF8')::jsonb#>>'{attributes,aggregate.after_version}'=$8),
(SELECT count(*) FROM public.identity_outbox_bindings WHERE command_id=$2),
(SELECT count(*) FROM identity.status_cascades WHERE tenant_id=$1 AND command_id=$3)`, string(spec.TenantID), mustCommandBytes(t, command), string(command), adminMFAResetAction, int16(audit.OutcomeDenied), string(spec.UserID), string(spec.AdministratorID), strconv.FormatUint(spec.ExpectedAuthorityVersion, 10)).Scan(&journal, &reserved, &audits, &deniedAudits, &events, &cascades); err != nil || journal != "aborted" || reserved != 0 || audits != 1 || deniedAudits != 1 || events != 0 || cascades != 0 {
		t.Fatal("failed reset must retain only its exact aborted receipt and denied no-change audit", err)
	}
}
