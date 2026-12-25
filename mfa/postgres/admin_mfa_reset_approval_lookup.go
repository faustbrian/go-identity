package mfapostgres

import (
	"context"
	"encoding/base64"
	"errors"
	"strconv"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	"github.com/jackc/pgx/v5"
)

// observeOriginalAdminMFAResetApproval resolves only the opaque approval
// reference and exact reset intent. It does not lock or consume the approval.
// The reset must authenticate the original capture and fence the retained
// epochs before reserving this same original under the transaction's row lock.
func observeOriginalAdminMFAResetApproval(ctx context.Context, store adminMFAResetApprovalStore, ref mfa.AdminMFAResetApprovalReference, intent mfa.AdminMFAResetIntent) (adminMFAResetApprovalOriginal, error) {
	var zero adminMFAResetApprovalOriginal
	if err := adminMFAResetApprovalStoreReady(ctx, store); err != nil {
		return zero, err
	}
	digest, err := intent.Digest()
	if err != nil || ref.Validate() != nil {
		return zero, invalidAuthority()
	}
	id, err := base64.RawURLEncoding.Strict().DecodeString(string(ref.ID()))
	if err != nil || len(id) != 16 {
		return zero, invalidAuthority()
	}
	s := intent.Spec()
	out := adminMFAResetApprovalOriginal{reference: ref, intent: intent}
	var policyVersion, userVersion, authorityVersion string
	err = store.sql.query(ctx, adminMFAResetApprovalObserveSQL,
		[]any{string(s.TenantID), id, string(s.UserID), string(s.AdministratorID), string(s.ApproverID), int16(s.Target), string(s.FactorID), strconv.FormatUint(s.ExpectedAuthorityVersion, 10), digest[:]},
		&out.policyID, &policyVersion, &out.authorityNamespace, &userVersion, &authorityVersion, &out.capturedAt, &out.validUntil)
	if errors.Is(err, pgx.ErrNoRows) {
		return zero, identity.ForbiddenError{}
	}
	if err != nil {
		return zero, attemptStoreError(ctx, err)
	}
	out.policyVersion, err = strconv.ParseUint(policyVersion, 10, 64)
	if err != nil {
		return zero, identity.UnavailableError{}
	}
	out.approverUserVersion, err = strconv.ParseUint(userVersion, 10, 64)
	if err != nil {
		return zero, identity.UnavailableError{}
	}
	out.approverAuthorityVersion, err = strconv.ParseUint(authorityVersion, 10, 64)
	if err != nil || out.validate() != nil {
		return zero, identity.UnavailableError{}
	}
	if err := identity.CallerCause(ctx); err != nil {
		return zero, err
	}
	return out, nil
}

// Leave reservation attribution out of the unlocked projection. It is
// observed only under the exact row lock at the actual reservation boundary.
const adminMFAResetApprovalObserveSQL = `SELECT policy_id,policy_version::text,authority_namespace,
approver_user_version::text,approver_authority_version::text,captured_at,valid_until
FROM identity_mfa.admin_reset_approvals WHERE ` + adminMFAResetApprovalIntentWhereSQL
