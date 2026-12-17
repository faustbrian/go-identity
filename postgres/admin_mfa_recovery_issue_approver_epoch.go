package postgres

import (
	"context"
	"slices"
	"strconv"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

// RequireAdminMFARecoveryIssueApproverAuthority fences the retained independent
// approver's current user and authorization epochs during the exact native
// recovery-issuance Apply. All target, issuer and approver user locks precede
// authorization locks and remain in this same Work until commit or abort.
//
// The native owner must first authenticate originalApproval's committed capture
// with RequireAdminMFARecoveryIssueOriginalApproval and reconstruct approver and
// expected from that same retained capture, not from fresh current snapshots.
// Its capture digest binds those retained epochs. This check binds the approver
// to that capture's human actor and exact issue intent; it does not authenticate
// the original capture, decide policy, check the issuer's session, reserve an
// approval, issue recovery material or create a session.
func (w Work) RequireAdminMFARecoveryIssueApproverAuthority(ctx context.Context, owner FeatureExecutionContributor, issue identity.Command, originalApproval identity.Command, approver identity.User, expected UserAuthorizationAdmission) error {
	if err := w.RequireFeatureCommand(ctx, owner, issue); err != nil {
		return err
	}
	b, registered, _, err := w.FeatureScope(owner)
	if err != nil || !adminMFARecoveryIssueApproverScope(b, registered, issue, originalApproval, approver, expected) {
		return w.fail(ctx, invalidWork())
	}

	ids := []identity.UserID{b.UserID, identity.UserID(b.ActorID), approver.ID}
	slices.Sort(ids)
	for _, id := range slices.Compact(ids) {
		if id == approver.ID {
			if err := w.requireActiveUserRecord(ctx, approver); err != nil {
				return err
			}
			continue
		}
		var version string
		if err := w.adminMFAResetReadUserVersion(ctx, b.TenantID, id, &version); err != nil {
			return err
		}
		value, err := strconv.ParseUint(version, 10, 64)
		if err != nil || value == 0 || strconv.FormatUint(value, 10) != version {
			return w.fail(ctx, identity.UnavailableError{})
		}
	}

	// This local lookup key is not a new command or an actor-admission profile.
	// The unchanged Work continues to belong to the recovery issuance operation.
	lookup := b
	lookup.UserID = approver.ID
	if err := w.requireActiveUserAuthorization(ctx, lookup, expected); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return w.fail(ctx, err)
	}
	return nil
}

func adminMFARecoveryIssueApproverScope(b identity.CommandBinding, registered FeatureRegistration, issue, originalApproval identity.Command, approver identity.User, expected UserAuthorizationAdmission) bool {
	op := adminMFARecoveryIssueOriginalIssueOperation()
	issued, ok := issue.Feature()
	if !ok || issued.Binding != b || issued.Operation != op ||
		registered != (FeatureRegistration{Operation: op, Contributor: ContributorDescriptor{Owner: "identity/mfa/postgres", ContractID: "identity.mfa", Version: 1}}) ||
		b.ValidateFor(op) != nil || b.RecordID != string(b.UserID) || b.ActorKind != authorization.SubjectUser {
		return false
	}
	original, ok := adminMFARecoveryIssueOriginalCaptureCommand(issue, originalApproval)
	return ok && original.Binding.ActorID == identity.ActorID(approver.ID) &&
		approver.Validate(b.TenantID) == nil && approver.Status == identity.StatusActive &&
		approver.ID != b.UserID && approver.ID != identity.UserID(b.ActorID) &&
		expected.Scope.Validate() == nil && expected.Version > 0 &&
		expected.Scope.TenantID == authorization.TenantID(b.TenantID) && expected.Scope.SubjectID == authorization.SubjectID(approver.ID)
}
