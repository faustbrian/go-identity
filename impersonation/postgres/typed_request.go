package impersonationpostgres

import (
	"context"
	"errors"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/impersonation"
)

const grantRequestOriginalSQL = `SELECT request_digest,encrypted_payload,requested_at,expires_at
 FROM identity_impersonation.grants WHERE tenant_id=$1 AND grant_id=$2 AND requester_id=$3 AND target_id=$4`

// RequestGrant submits a keyed request and returns its original pending Grant
// only after a committed receipt and current authorization. Later transitions
// do not change this result. If projection is unavailable after commit, the
// committed receipt is retained; a disclosure denial withholds both values.
// For other outcomes, inspect the receipt as with Request.
func (s *KeyedRequestService) RequestGrant(ctx context.Context, input KeyedRequestInput) (impersonation.RequestResult, identity.CommandResult, error) {
	if s == nil || s.native == nil || ctx == nil {
		return impersonation.RequestResult{}, identity.CommandResult{}, impersonation.ErrInvalidInput
	}
	bounded, stop := context.WithTimeout(ctx, s.native.config.Coordinator.MaximumDuration)
	defer stop()
	receipt, err := s.Request(bounded, input)
	if err != nil || receipt.Outcome != identity.CommitOutcomeCommitted {
		return impersonation.RequestResult{}, receipt, err
	}
	return s.native.projectRequestGrant(bounded, input.Authentication, receipt)
}

// RecoverRequestGrant recovers the immutable pending Grant from the exact
// original Request binding. It requires both current recovery permission and
// current Request permission for the original target and scope. The returned
// snapshot does not assert current grant status or authorize use.
func (s *Service) RecoverRequestGrant(ctx context.Context, auth Authentication, binding identity.CommandBinding) (impersonation.RequestResult, identity.CommandResult, error) {
	if s == nil || s.pool == nil || ctx == nil {
		return impersonation.RequestResult{}, identity.CommandResult{}, impersonation.ErrInvalidInput
	}
	if binding.OperationID != requestAction {
		return impersonation.RequestResult{}, identity.CommandResult{}, identity.ForbiddenError{}
	}
	bounded, stop := context.WithTimeout(ctx, s.config.Coordinator.MaximumDuration)
	defer stop()
	receipt, err := s.Recover(bounded, auth, binding)
	if err != nil || receipt.Outcome != identity.CommitOutcomeCommitted {
		return impersonation.RequestResult{}, receipt, err
	}
	return s.projectRequestGrant(bounded, auth, receipt)
}

func (s *Service) projectRequestGrant(ctx context.Context, auth Authentication, receipt identity.CommandResult) (impersonation.RequestResult, identity.CommandResult, error) {
	var zero impersonation.RequestResult
	op, _ := approvalOperation(requestAction)
	binding := receipt.Binding
	id := impersonation.GrantID(binding.RecordID)
	requester := identity.UserID(binding.ActorID)
	if receipt.Outcome != identity.CommitOutcomeCommitted || receipt.Validate() != nil || receipt.Feature == nil ||
		receipt.Feature.Operation != op || receipt.Feature.BeforeVersion != 0 || receipt.Feature.AfterVersion != 1 ||
		binding.CorrelationID != string(binding.CommandID) || binding.RecordID != string(binding.CommandID) ||
		binding.ActorKind != authorization.SubjectUser || requester == binding.UserID || !validStoredGrantKey(binding.TenantID, id) {
		return zero, identity.CommandResult{}, identity.UnavailableError{}
	}
	grant, err := s.readOriginalRequestGrant(ctx, binding, id, requester)
	if err != nil {
		if errors.Is(err, errReasonErased) {
			retained, projectionErr := s.readErasedRequestMetadata(ctx, binding, requester)
			if projectionErr != nil {
				return zero, receipt, projectionErr
			}
			current := s.binding(requestAction, binding.CommandID, id, binding.TenantID, requester, binding.UserID)
			if authErr := s.authorize(ctx, current, retained.scope); authErr != nil {
				return zero, identity.CommandResult{}, authErr
			}
			if authErr := s.requireActor(ctx, auth, binding); authErr != nil {
				return zero, identity.CommandResult{}, authErr
			}
		}
		return zero, receipt, err
	}
	current := s.binding(requestAction, binding.CommandID, id, binding.TenantID, requester, binding.UserID)
	if err := s.authorize(ctx, current, grant.Request().Scope()); err != nil {
		return zero, identity.CommandResult{}, err
	}
	if err := s.requireActor(ctx, auth, binding); err != nil {
		return zero, identity.CommandResult{}, err
	}
	if err := ctx.Err(); err != nil {
		return zero, receipt, err
	}
	return impersonation.RequestResult{Grant: grant}, receipt, nil
}

func (s *Service) readOriginalRequestGrant(ctx context.Context, binding identity.CommandBinding, id impersonation.GrantID, requester identity.UserID) (impersonation.Grant, error) {
	var digest, payload []byte
	var requestedAt, expiresAt time.Time
	err := s.pool.Raw().QueryRow(ctx, grantRequestOriginalSQL, string(binding.TenantID), string(id), string(requester), string(binding.UserID)).
		Scan(&digest, &payload, &requestedAt, &expiresAt)
	requestedAt, expiresAt = requestedAt.UTC(), expiresAt.UTC()
	if err != nil || len(digest) != 32 || !storageExactTime(requestedAt) || !storageExactTime(expiresAt) {
		return impersonation.Grant{}, storageReadError(ctx)
	}
	if len(payload) == 0 {
		return impersonation.Grant{}, errReasonErased
	}
	original, err := openRequest(ctx, s.config.Envelopes, binding.TenantID, id, requester, binding.UserID, [32]byte(digest), payload)
	if err != nil || original.request.Policy().ID() != binding.PolicyID || original.request.Policy().Version() != binding.PolicyVersion {
		return impersonation.Grant{}, storageReadError(ctx)
	}
	grant, err := impersonation.NewPendingGrant(id, original.request, requestedAt)
	if err != nil || !grant.ExpiresAt().Equal(expiresAt) {
		return impersonation.Grant{}, storageReadError(ctx)
	}
	return grant, nil
}
