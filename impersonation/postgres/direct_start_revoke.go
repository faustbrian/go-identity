package impersonationpostgres

import (
	"context"
	"errors"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/impersonation"
	kernel "github.com/faustbrian/go-identity/postgres"
)

const directRevocableVersionSQL = `SELECT a.version::integer
 FROM identity_impersonation.grants g
 JOIN identity_impersonation.active_grants a ON a.tenant_id=g.tenant_id AND a.grant_id=g.grant_id
 WHERE g.tenant_id=$1 AND g.grant_id=$2 AND g.required_approvals=0 AND g.state='requested' AND g.version=1
 AND a.approval_command_id IS NULL AND a.state='active' AND a.version=1
 AND g.requester_id=a.actor_id AND g.target_id=a.target_id AND g.request_digest=a.request_digest
 AND g.requested_at=a.started_at AND g.expires_at=a.expires_at
 AND NOT EXISTS (SELECT 1 FROM identity_impersonation.revocations r WHERE r.tenant_id=g.tenant_id AND r.grant_id=g.grant_id)
 AND NOT EXISTS (SELECT 1 FROM identity_impersonation.stops s WHERE s.tenant_id=g.tenant_id AND s.grant_id=g.grant_id)
 AND identity_impersonation.revocation_ready()`

const directRevocationActiveSQL = `UPDATE identity_impersonation.active_grants SET state='revoked',version=2
 WHERE tenant_id=$1 AND grant_id=$2 AND actor_id=$3 AND target_id=$4 AND request_digest=$5
 AND state='active' AND version=1 AND approval_command_id IS NULL AND started_at<=$6 AND activation_command_id<>$7`

func (s *Service) prepareDirectRevoke(ctx context.Context, input RevokeInput) (PreparedCommand, error) {
	if ctx == nil || !s.revocation || input.ExpectedVersion != 1 || string(input.CommandID) == string(input.GrantID) {
		return PreparedCommand{}, impersonation.ErrInvalidInput
	}
	if _, err := identity.ParseCommandID(string(input.CommandID)); err != nil {
		return PreparedCommand{}, impersonation.ErrInvalidInput
	}
	if !validStoredGrantKey(input.Authentication.Tenant, input.GrantID) || input.Reason.StorageText() == "" {
		return PreparedCommand{}, impersonation.ErrInvalidInput
	}
	bounded, cancel := context.WithTimeout(ctx, s.config.Coordinator.MaximumDuration)
	defer cancel()
	actor, err := authenticateActor(bounded, s.sessions, s.config.Session, s.config.CSRFKey, input.Authentication)
	if err != nil {
		return PreparedCommand{}, startAuthenticationError(err)
	}
	spec, err := actor.observed.Session.Bindings()
	if err != nil || spec.TenantID != input.Authentication.Tenant {
		return PreparedCommand{}, identity.ForbiddenError{}
	}
	rows, err := s.pool.Raw().Query(bounded, directGrantSelectSQL, string(spec.TenantID), string(input.GrantID))
	if err != nil {
		return PreparedCommand{}, storageReadError(bounded)
	}
	grant, err := decodeGrantRecord(bounded, rows, validDirectGrantIntent)
	if errors.Is(err, impersonation.ErrConflict) {
		return PreparedCommand{}, identity.ForbiddenError{}
	}
	if err != nil {
		return PreparedCommand{}, err
	}
	b := s.binding(revokeAction, input.CommandID, grant.id, grant.tenant, spec.UserID, grant.target)
	if err := s.authorizeRevocation(bounded, b); err != nil {
		return PreparedCommand{}, err
	}
	rows, err = s.pool.Raw().Query(bounded, directRevocableVersionSQL, string(grant.tenant), string(grant.id))
	if err != nil {
		return PreparedCommand{}, storageReadError(bounded)
	}
	if err := requireRevocableVersion(bounded, rows, 1); err != nil {
		if errors.Is(err, impersonation.ErrConflict) {
			return PreparedCommand{}, identity.ConflictError{CommandID: b.CommandID}
		}
		return PreparedCommand{}, err
	}
	intent, err := s.sealRevocation(bounded, b, grant, input.Reason, 1)
	if err != nil {
		return PreparedCommand{}, err
	}
	return s.prepare(bounded, &approvalPhase{service: s, binding: b, actor: actor, observed: grant, revoke: &intent}, input.Network)
}

func (p *approvalPhase) applyDirectRevocation(ctx context.Context, w kernel.Work, g grantRecord, at time.Time) error {
	b, r := p.binding, *p.revoke
	op, _ := approvalOperation(revokeAction)
	if ctx == nil || !validDirectGrantIntent(g) || b.ValidateFor(op) != nil || b.TenantID != g.tenant || b.RecordID != string(g.id) || b.UserID != g.target ||
		b.ActorKind != authorization.SubjectUser || identity.UserID(b.ActorID) == g.target || r.before != 1 ||
		len(r.payload) == 0 || len(r.payload) > maximumCustodyEnvelope || !storageExactTime(at) || at.Before(g.requestedAt) {
		return invalidStorageInput()
	}
	rows, err := w.Query(ctx, directRevocableVersionSQL, string(g.tenant), string(g.id))
	if err != nil {
		return err
	}
	if err := requireRevocableVersion(ctx, rows, r.before); err != nil {
		return err
	}
	args := append(revocationActiveArgs(g), at, string(b.CommandID))
	count, err := w.Exec(ctx, directRevocationActiveSQL, args...)
	if err != nil {
		return err
	}
	if count != 1 {
		return impersonation.ErrConflict
	}
	count, err = w.Exec(ctx, revocationInsertSQL, revocationInsertArgs(g, b, r, at)...)
	if err != nil {
		return err
	}
	if count != 1 {
		return impersonation.ErrConflict
	}
	return nil
}
