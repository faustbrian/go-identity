package mfapostgres

import (
	"context"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	kernel "github.com/faustbrian/go-identity/postgres"
)

// RequireAdminMFARecoveryIssuePreparationApproval rejects a missing, mismatched,
// uncommitted or expired original issuance-only approval before generation.
// It borrows only the exact registered preparation Work and does not reserve,
// lock or mutate the native approval row, create a pool or recover a command.
//
// Nil is an early admission result, never retained issuance authority. The
// composer separately fences present approver/admin/session authorization;
// Apply must observe and authenticate again and reserve the original approval.
// Every returned error must abort the owning preparation callback.
func RequireAdminMFARecoveryIssuePreparationApproval(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, issue identity.Command, reference mfa.AdminMFARecoveryIssueApprovalReference, intent mfa.AdminMFARecoveryIssueIntent) error {
	if err := w.RequireAdminMFARecoveryIssuePreparationCommand(ctx, owner, issue); err != nil {
		return err
	}
	binding, registration, _, err := w.FeatureScope(owner)
	if err != nil {
		return err
	}
	if err := adminMFARecoveryIssueApprovalConsumptionScope(issue, binding, registration, reference, intent); err != nil {
		return err
	}
	original, err := observeOriginalAdminMFARecoveryIssueApproval(ctx, adminMFARecoveryIssueApprovalStore{sql: completionTOTPStore(w)}, reference, intent)
	if err != nil {
		return err
	}
	if original.policyID != binding.PolicyID || original.policyVersion != binding.PolicyVersion {
		return identity.ForbiddenError{}
	}
	capture, err := adminMFARecoveryIssueApprovalOriginalCaptureCommand(original)
	if err != nil {
		return err
	}
	if err := w.RequireAdminMFARecoveryIssuePreparationApproval(ctx, owner, issue, capture); err != nil {
		return err
	}
	// Read after journal authentication, which can wait for shared history
	// locks. Such waits must not renew the original exclusive approval cutoff.
	now, err := w.DatabaseTime(ctx)
	if err != nil {
		return err
	}
	if err := adminMFARecoveryIssuePreparationApprovalTime(original, now); err != nil {
		return err
	}
	return identity.CallerCause(ctx)
}

func adminMFARecoveryIssuePreparationApprovalTime(original adminMFARecoveryIssueApprovalOriginal, now time.Time) error {
	if original.validate() != nil || !adminMFAResetApprovalTime(now) || now.Before(original.capturedAt) || !now.Before(original.validUntil) {
		return identity.ForbiddenError{}
	}
	return nil
}
