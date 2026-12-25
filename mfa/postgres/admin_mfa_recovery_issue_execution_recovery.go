package mfapostgres

import (
	"context"
	"encoding/base64"
	"errors"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/jackc/pgx/v5"
)

// RecoverAdminMFARecoveryIssueParticipant contributes only native noncommit
// evidence for the original exact reference and typed intent. The session owner
// must obtain those inputs from the original authenticated request, not select
// a new reference or reconstruct current authority during recovery.
//
// The coordinator excludes old writers under its retained claim/journal and
// tenant fences. A positively present, exact, unreserved original approval plus
// no association for this command proves that native issuance never committed:
// StageAdminMFARecoveryIssueApprovalConsumption must reserve the original row
// in the same Work as issuer/delivery staging, and the approval migration's
// immutable reservation trigger forbids clearing or replacing that association.
// Original rows and their command associations must remain retained; pruning
// requires its own authoritative retained-outcome owner before this is selected.
//
// Missing, incompatible, associated or unreadable evidence never proves
// noncommit. This cannot authenticate the original capture or establish issuance
// success; RecoveryWork exposes no retained-key capture guard. It returns no
// receipt, invokes no policy/signing/delivery, and opens no other transaction.
// All other native participants must independently prove their own effects
// absent before the coordinator can terminalize the complete command.
func RecoverAdminMFARecoveryIssueParticipant(ctx context.Context, w kernel.RecoveryWork, owner kernel.FeatureExecutionContributor, reference mfa.AdminMFARecoveryIssueApprovalReference, intent mfa.AdminMFARecoveryIssueIntent) (kernel.RecoveryStatus, error) {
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
	return recoverAdminMFARecoveryIssueParticipant(ctx, recoveryWorkStore(w.Query, nil).sql.query, binding, registration, life, reference, intent)
}

func recoverAdminMFARecoveryIssueParticipant(ctx context.Context, query func(context.Context, string, []any, ...any) error, binding identity.CommandBinding, registration kernel.FeatureRegistration, life kernel.LifecyclePlan, reference mfa.AdminMFARecoveryIssueApprovalReference, intent mfa.AdminMFARecoveryIssueIntent) (kernel.RecoveryStatus, error) {
	if ctx == nil || query == nil || !adminMFARecoveryIssueExecutionRecoveryScope(binding, registration, life, reference, intent) {
		return kernel.RecoveryUnknown, invalidAuthority()
	}
	if err := identity.CallerCause(ctx); err != nil {
		return kernel.RecoveryUnknown, err
	}
	// The existing original reader requires a complete store, but this borrowed
	// capability deliberately denies mutation rather than exposing an executor.
	store := adminMFARecoveryIssueApprovalStore{sql: totpAttemptSQL{query: query,
		exec: func(context.Context, string, ...any) (int64, error) { return 0, invalidAuthority() },
	}}
	original, err := observeOriginalAdminMFARecoveryIssueApproval(ctx, store, reference, intent)
	if err != nil {
		var denied identity.ForbiddenError
		if errors.As(err, &denied) {
			return kernel.RecoveryUnknown, nil
		}
		return kernel.RecoveryUnknown, err
	}
	if original.policyID != binding.PolicyID || original.policyVersion != binding.PolicyVersion {
		return kernel.RecoveryUnknown, nil
	}
	args, err := original.args()
	if err != nil {
		return kernel.RecoveryUnknown, err
	}
	var reserved []byte
	err = query(ctx, adminMFARecoveryIssueExecutionOriginalSQL, args, &reserved)
	if cause := identity.CallerCause(ctx); cause != nil {
		return kernel.RecoveryUnknown, cause
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return kernel.RecoveryUnknown, nil
	}
	if err != nil {
		return kernel.RecoveryUnknown, attemptStoreError(ctx, err)
	}
	if reserved != nil {
		// Even an exact association is not a committed receipt. Competing or
		// malformed associations likewise cannot become negative evidence.
		return kernel.RecoveryUnknown, nil
	}
	id, err := base64.RawURLEncoding.Strict().DecodeString(string(binding.CommandID))
	if err != nil || len(id) != 16 {
		return kernel.RecoveryUnknown, invalidAuthority()
	}
	var associated bool
	err = query(ctx, adminMFARecoveryIssueExecutionAssociationSQL, []any{string(binding.TenantID), id}, &associated)
	if cause := identity.CallerCause(ctx); cause != nil {
		return kernel.RecoveryUnknown, cause
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return kernel.RecoveryNotCommitted, nil
	}
	if err != nil {
		return kernel.RecoveryUnknown, attemptStoreError(ctx, err)
	}
	if !associated {
		return kernel.RecoveryUnknown, identity.UnavailableError{}
	}
	return kernel.RecoveryUnknown, nil
}

func adminMFARecoveryIssueExecutionRecoveryScope(b identity.CommandBinding, registration kernel.FeatureRegistration, life kernel.LifecyclePlan, reference mfa.AdminMFARecoveryIssueApprovalReference, intent mfa.AdminMFARecoveryIssueIntent) bool {
	op := adminMFARecoveryIssueActorOperation()
	if reference.Validate() != nil || intent.Validate() != nil || b.ValidateFor(op) != nil ||
		registration != (kernel.FeatureRegistration{Contributor: kernel.ContributorDescriptor{Owner: "identity/mfa/postgres", ContractID: "identity.mfa", Version: 1}, Operation: op}) {
		return false
	}
	s := intent.Spec()
	return b.TenantID == s.TenantID && b.UserID == s.UserID && b.ActorID == s.AdministratorID &&
		b.ActorKind == authorization.SubjectUser && b.RecordID == string(s.UserID) && b.CorrelationID == string(b.CommandID) &&
		b.CommandID != reference.ID() && b.CommandID != s.ResetCommandID && reference.ID() != s.ResetCommandID &&
		life == (kernel.LifecyclePlan{EventType: "factor.recovery_capability_issued.v1", BeforeVersion: s.ResetFactorAuthorityVersion, AfterVersion: s.ResetFactorAuthorityVersion})
}

// PK-bounded positive original-row evidence. SHARE keeps a NULL association
// stable through the borrowed recovery transaction; a missing row is Unknown.
const adminMFARecoveryIssueExecutionOriginalSQL = `SELECT reserved_command_id FROM identity_mfa.admin_recovery_issue_approvals WHERE ` + adminMFARecoveryIssueApprovalOriginalWhereSQL + ` FOR SHARE`

// Do not add approval/target/intent filters: an unexpected association elsewhere
// must remain a contradiction. The existing partial unique reserved-command
// index bounds this lookup. Absence alone never proves native noncommit.
const adminMFARecoveryIssueExecutionAssociationSQL = `SELECT true FROM identity_mfa.admin_recovery_issue_approvals WHERE tenant_id=$1 AND reserved_command_id=$2 LIMIT 1`
