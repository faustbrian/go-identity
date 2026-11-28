package impersonationpostgres

import (
	"context"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/impersonation"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
)

func (s *Service) prepareDirectStart(ctx context.Context, input KeyedDirectStartInput, commandID identity.CommandID) (PreparedActivation, error) {
	if s == nil || ctx == nil || s.quorumMode != directStartStorage || !s.config.Policy.AllowsDirectActivation() {
		return PreparedActivation{}, impersonation.ErrInvalidInput
	}
	if _, err := identity.ParseCommandID(string(commandID)); err != nil {
		return PreparedActivation{}, impersonation.ErrInvalidInput
	}
	actor, err := authenticateActor(ctx, s.sessions, s.config.Session, s.config.CSRFKey, input.Authentication)
	if err != nil {
		return PreparedActivation{}, startAuthenticationError(err)
	}
	spec, err := actor.observed.Session.Bindings()
	if err != nil || spec.UserID == input.Target {
		return PreparedActivation{}, identity.ForbiddenError{}
	}
	grantID, err := identity.NewCommandID()
	if err != nil || grantID == commandID {
		return PreparedActivation{}, identity.UnavailableError{}
	}
	b := s.binding(startAction, commandID, impersonation.GrantID(grantID), spec.TenantID, spec.UserID, input.Target)
	if err := s.authorize(ctx, b, input.Scope); err != nil {
		return PreparedActivation{}, err
	}
	original, target, err := s.observeOriginalRequest(ctx, actor, b, input.Scope, input.Reason, input.Duration)
	if err != nil {
		return PreparedActivation{}, err
	}
	sealed, err := sealRequest(ctx, s.config.Envelopes, s.config.EnvelopeKey, impersonation.GrantID(grantID), original)
	if err != nil {
		return PreparedActivation{}, err
	}
	phase := &approvalPhase{service: s, binding: b, actor: actor, original: original, target: target, payload: sealed,
		observed: grantRecord{tenant: b.TenantID, id: impersonation.GrantID(grantID), requester: spec.UserID, target: target.ID, digest: original.request.Digest()},
		start:    &activationIntent{direct: true}}
	return s.prepareDerivedStart(ctx, input.Network, phase, spec)
}

func (p *approvalPhase) directStart() bool { return p.start != nil && p.start.direct }

func (p *approvalPhase) directActivationAt(at time.Time, input impersonation.ActivationInput) (impersonation.ActiveBindings, error) {
	// PostgreSQL compares the persisted instants exactly; never round the
	// original parent deadline up to the next representable instant.
	input.At = at.UTC().Truncate(time.Microsecond)
	input.ParentExpiresAt = input.ParentExpiresAt.UTC().Truncate(time.Microsecond)
	_, active, err := impersonation.ActivateWithoutApproval(p.original.request, input)
	return active.Bindings(), err
}

func (s *Service) readSelectedActivation(ctx context.Context, tenant identity.TenantID, digest session.TokenDigest) (activationRecord, error) {
	switch s.quorumMode {
	case directStartStorage:
		return readDirectActivation(ctx, s.pool, tenant, digest)
	case configurableApprovalStorage:
		return readConfigurableActivation(ctx, s.pool, tenant, digest)
	default:
		return readActivation(ctx, s.pool, tenant, digest)
	}
}

const directGrantSelectSQL = grantSelectSQL + " AND required_approvals=0 AND state='requested'"

func lockDirectStartGrant(ctx context.Context, w kernel.Work, b identity.CommandBinding) (grantRecord, error) {
	if !validStoredGrantKey(b.TenantID, impersonation.GrantID(b.RecordID)) {
		return grantRecord{}, invalidStorageInput()
	}
	rows, err := w.Query(ctx, directGrantSelectSQL+" FOR UPDATE", string(b.TenantID), b.RecordID)
	if err != nil {
		return grantRecord{}, err
	}
	return decodeGrantRecord(ctx, rows, validDirectGrantIntent)
}

func validDirectGrantIntent(g grantRecord) bool {
	return validGrantIntent(g) && g.version == 1 && g.expiresAt.After(g.requestedAt) && g.expiresAt.Sub(g.requestedAt) <= impersonation.MaximumDuration
}

const directStartRecoverySQL = `SELECT 1 FROM identity_impersonation.active_grants a
 JOIN identity_impersonation.grants g ON g.tenant_id=a.tenant_id AND g.grant_id=a.grant_id
 WHERE a.tenant_id=$1 AND a.grant_id=$2 AND a.activation_command_id=$3 AND a.actor_id=$4 AND a.target_id=$5
 AND a.policy_id=$6 AND a.policy_version=$7::text::numeric AND a.approval_command_id IS NULL
 AND g.required_approvals=0 AND g.state='requested' AND g.version=1
 AND g.requester_id=a.actor_id AND g.target_id=a.target_id AND g.request_digest=a.request_digest
 AND g.requested_at=a.started_at AND g.expires_at=a.expires_at`

func recoverDirectStart(ctx context.Context, w kernel.RecoveryWork, b identity.CommandBinding) (kernel.RecoveryStatus, error) {
	_, args, err := activationRecoveryQuery(b)
	if err != nil {
		return kernel.RecoveryUnknown, err
	}
	rows, err := w.Query(ctx, directStartRecoverySQL, args...)
	if err != nil {
		return kernel.RecoveryUnknown, err
	}
	return decodeGrantEffect(ctx, rows)
}
