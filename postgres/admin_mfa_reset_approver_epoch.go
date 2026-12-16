package postgres

import (
	"context"
	"slices"
	"strconv"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

// RequireAdminMFAResetApproverEpoch locks the current target, initiator and
// independently captured approver in deterministic user-ID order during the
// exact original reset Apply. It verifies the captured approver's directory and
// authorization epochs. This is not a policy decision or evidence that the
// approval exists; the MFA owner must separately authenticate and reserve the
// original capture. The initiator's actual session is separately required.
func (w Work) RequireAdminMFAResetApproverEpoch(ctx context.Context, owner FeatureExecutionContributor, command identity.Command, approver identity.User, expected UserAuthorizationAdmission) error {
	if err := w.RequireFeatureCommand(ctx, owner, command); err != nil {
		return err
	}
	b, registered, life, err := w.FeatureScope(owner)
	if err != nil || !adminMFAResetApproverEpochScope(b, registered, life, approver, expected) {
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
		err := w.adminMFAResetReadUserVersion(ctx, b.TenantID, id, &version)
		if err != nil {
			return err
		}
		value, err := strconv.ParseUint(version, 10, 64)
		if err != nil || value == 0 || strconv.FormatUint(value, 10) != version {
			return w.fail(ctx, identity.UnavailableError{})
		}
	}
	lookup := b
	lookup.UserID = approver.ID
	return w.requireActiveUserAuthorization(ctx, lookup, expected)
}

func adminMFAResetApproverEpochScope(b identity.CommandBinding, registered FeatureRegistration, life LifecyclePlan, approver identity.User, expected UserAuthorizationAdmission) bool {
	op := adminMFAResetApprovalWorkOperation()
	return registered == (FeatureRegistration{Operation: op, Contributor: ContributorDescriptor{Owner: "identity/mfa/postgres", ContractID: "identity.mfa", Version: 1}}) &&
		b.ValidateFor(op) == nil && b.RecordID == string(b.UserID) && b.ActorKind == authorization.SubjectUser &&
		life.EventType == "factor.reset.v1" && life.EventIndex == 0 && life.BeforeVersion > 0 && life.BeforeVersion < ^uint64(0) && life.AfterVersion == life.BeforeVersion+1 &&
		approver.Validate(b.TenantID) == nil && approver.Status == identity.StatusActive && approver.ID != b.UserID &&
		approver.ID != identity.UserID(b.ActorID) && expected.Scope.Validate() == nil && expected.Version > 0 &&
		expected.Scope.TenantID == authorization.TenantID(b.TenantID) && expected.Scope.SubjectID == authorization.SubjectID(approver.ID)
}

func (w Work) adminMFAResetReadUserVersion(ctx context.Context, tenant identity.TenantID, user identity.UserID, version *string) error {
	rows, err := w.Query(ctx, `SELECT version::text FROM identity.users WHERE tenant_id=$1 AND user_id=$2 AND status='active' FOR SHARE`,
		string(tenant), string(user))
	if err != nil {
		return err
	}
	defer rows.Close()
	if !rows.Next() {
		if err := rows.Err(); err != nil {
			return w.fail(ctx, readFailure(ctx, err))
		}
		return w.fail(ctx, identity.ForbiddenError{})
	}
	if err := rows.Scan(version); err != nil {
		return w.fail(ctx, readFailure(ctx, err))
	}
	if rows.Next() || rows.Err() != nil {
		return w.fail(ctx, identity.UnavailableError{})
	}
	return nil
}
