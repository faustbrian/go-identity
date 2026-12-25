package mfapostgres

import (
	"context"
	"encoding/base64"
	"errors"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	kernel "github.com/faustbrian/go-identity/postgres"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
)

// RecoverAdminMFARecoveryIssueApprovalCapture reads original historical capture
// metadata for an authenticated retry, never approval or commit proof from a row.
// The caller must first authenticate the same keyed committed capture command
// and compare the returned capture field with that exact original command. The
// reconstructed digest includes original epochs and cutoff, not current values.
// No row alone establishes that authentication, even when its structure matches.
//
// Expired historical capture can return its original locator metadata; actual
// issuance must still deny expiry under the native locked database-time fence.
// This does not renew, reserve, issue, read a session, or return an address/reason
// from storage. Pool lifetime remains external. The read uses the incumbent MFA
// primary-read ceiling of five seconds; an earlier caller deadline always wins.
func RecoverAdminMFARecoveryIssueApprovalCapture(ctx context.Context, pool *database.Pool, binding identity.CommandBinding, intent mfa.AdminMFARecoveryIssueIntent) (AdminMFARecoveryIssueApprovalCaptureIntent, error) {
	var zero AdminMFARecoveryIssueApprovalCaptureIntent
	if ctx == nil || pool == nil || pool.Raw() == nil || !adminMFARecoveryIssueApprovalRecoveryBinding(binding, intent) {
		return zero, invalidAuthority()
	}
	if err := identity.CallerCause(ctx); err != nil {
		return zero, err
	}
	bounded, stop := context.WithTimeout(ctx, 5*time.Second)
	defer stop()
	// The native observation store requires both callbacks; explicitly deny
	// mutation rather than giving this read owner a pool-backed Exec capability.
	store := adminMFARecoveryIssueApprovalStore{sql: totpAttemptSQL{
		exec: func(context.Context, string, ...any) (int64, error) { return 0, invalidAuthority() },
		query: func(call context.Context, query string, args []any, dest ...any) error {
			return pool.Raw().QueryRow(call, query, args...).Scan(dest...)
		},
	}}
	return recoverAdminMFARecoveryIssueApprovalCapture(bounded, store, binding, intent)
}

func adminMFARecoveryIssueApprovalRecoveryBinding(binding identity.CommandBinding, intent mfa.AdminMFARecoveryIssueIntent) bool {
	if intent.Validate() != nil || binding.ValidateFor(adminMFARecoveryIssueApprovalActorOperation()) != nil {
		return false
	}
	s := intent.Spec()
	return binding.TenantID == s.TenantID && binding.UserID == s.UserID && binding.ActorKind == authorization.SubjectUser && binding.ActorID == s.ApproverID && binding.CommandID != s.ResetCommandID && binding.RecordID == string(binding.CommandID) && binding.CorrelationID == string(binding.CommandID)
}

func recoverAdminMFARecoveryIssueApprovalCapture(ctx context.Context, store adminMFARecoveryIssueApprovalStore, binding identity.CommandBinding, intent mfa.AdminMFARecoveryIssueIntent) (AdminMFARecoveryIssueApprovalCaptureIntent, error) {
	var zero AdminMFARecoveryIssueApprovalCaptureIntent
	if !adminMFARecoveryIssueApprovalRecoveryBinding(binding, intent) {
		return zero, invalidAuthority()
	}
	reference, err := mfa.ParseAdminMFARecoveryIssueApprovalReference("mfa-recovery-issue-approval.v1." + string(binding.CommandID))
	if err != nil {
		return zero, err
	}
	original, err := observeOriginalAdminMFARecoveryIssueApproval(ctx, store, reference, intent)
	if err != nil {
		return zero, err
	}
	if original.policyID != binding.PolicyID || original.policyVersion != binding.PolicyVersion {
		return zero, identity.ForbiddenError{}
	}
	observation := AdminMFARecoveryIssueApprovalObservation{state: &adminMFARecoveryIssueApprovalObservationState{original: original}}
	capture := AdminMFARecoveryIssueApprovalCaptureIntent{Intent: original.intent, Approver: observation.Approver(), Authorization: observation.Authorization(), ValidUntil: original.validUntil}
	if err := capture.validate(binding); err != nil {
		return zero, identity.UnavailableError{}
	}
	// This native reconstruction is subordinate to the original keyed journal;
	// it cannot turn missing/mismatched retained metadata into committed success.
	command, err := adminMFARecoveryIssueApprovalOriginalCaptureCommand(original)
	if err != nil {
		return zero, identity.UnavailableError{}
	}
	spec, ok := command.Feature()
	if !ok || spec.Binding != binding {
		return zero, identity.ForbiddenError{}
	}
	if err := identity.CallerCause(ctx); err != nil {
		return zero, err
	}
	return capture, nil
}

// RecoverAdminMFARecoveryIssueApprovalCaptureParticipant contributes only exact
// native noncommit evidence through the coordinator's borrowed recovery Work.
// The native participant retains intent from its original ResolveRequestKey;
// scope checks never authenticate caller-built intent. Any retained row stays
// Unknown, even an exact match: only the original keyed journal may establish
// successful capture. Other participants must separately prove their effects
// absent before the coordinator can terminalize NotCommitted or retry.
func RecoverAdminMFARecoveryIssueApprovalCaptureParticipant(ctx context.Context, w kernel.RecoveryWork, owner kernel.FeatureExecutionContributor, intent mfa.AdminMFARecoveryIssueIntent) (kernel.RecoveryStatus, error) {
	if ctx == nil {
		return kernel.RecoveryUnknown, invalidAuthority()
	}
	if err := identity.CallerCause(ctx); err != nil {
		return kernel.RecoveryUnknown, err
	}
	binding, registration, life, err := w.FeatureScope(owner)
	if err != nil {
		return kernel.RecoveryUnknown, err
	}
	return recoverAdminMFARecoveryIssueApprovalCaptureParticipant(ctx, recoveryWorkStore(w.Query, nil).sql.query, binding, registration, life, intent)
}

func recoverAdminMFARecoveryIssueApprovalCaptureParticipant(ctx context.Context, query func(context.Context, string, []any, ...any) error, binding identity.CommandBinding, registration kernel.FeatureRegistration, life kernel.LifecyclePlan, intent mfa.AdminMFARecoveryIssueIntent) (kernel.RecoveryStatus, error) {
	if ctx == nil || query == nil || !adminMFARecoveryIssueApprovalRecoveryBinding(binding, intent) {
		return kernel.RecoveryUnknown, invalidAuthority()
	}
	if err := identity.CallerCause(ctx); err != nil {
		return kernel.RecoveryUnknown, err
	}
	want := kernel.FeatureRegistration{Contributor: kernel.ContributorDescriptor{Owner: "identity/mfa/postgres", ContractID: "identity.mfa", Version: 1}, Operation: adminMFARecoveryIssueApprovalActorOperation()}
	if registration != want || life != (kernel.LifecyclePlan{EventType: "factor.recovery_issue_approval_recorded.v1", AfterVersion: 1}) {
		return kernel.RecoveryUnknown, invalidAuthority()
	}
	id, err := base64.RawURLEncoding.Strict().DecodeString(string(binding.CommandID))
	if err != nil || len(id) != 16 {
		return kernel.RecoveryUnknown, invalidAuthority()
	}
	var present bool
	err = query(ctx, adminMFARecoveryIssueApprovalCapturePresenceSQL, []any{string(binding.TenantID), id}, &present)
	if cause := identity.CallerCause(ctx); cause != nil {
		return kernel.RecoveryUnknown, cause
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return kernel.RecoveryNotCommitted, nil
	}
	if err != nil || !present {
		return kernel.RecoveryUnknown, identity.UnavailableError{}
	}
	return kernel.RecoveryUnknown, nil
}

// Exact native PK only. Additional intent/policy/epoch predicates could hide a
// contradictory retained capture and falsely turn it into noncommit evidence.
const adminMFARecoveryIssueApprovalCapturePresenceSQL = `SELECT true FROM identity_mfa.admin_recovery_issue_approvals
WHERE tenant_id=$1 AND approval_id=$2`
