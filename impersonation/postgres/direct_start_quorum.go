package impersonationpostgres

import (
	"context"
	"database/sql"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/impersonation"
	database "github.com/faustbrian/go-postgres"
)

// V12 keeps zero-threshold intent requested/v1 and reviewer-free activation
// active/v1 or terminal/v2. Read bindings rather than filtering corruption away.
// Every join uses an existing tenant/grant primary key; the approval existence
// probe uses the v10 tenant/grant/ordinal index without loading decision custody.
const directQuorumSnapshotProjectionSQL = `SELECT
 g.requester_id,g.target_id,g.requested_at,g.expires_at AS grant_expires_at,g.state,g.version,g.required_approvals,
 octet_length(g.request_digest)=32,
 a.state,a.version,a.started_at,a.expires_at AS child_expires_at,
 CASE WHEN a.grant_id IS NULL THEN false ELSE
  a.actor_id=g.requester_id AND a.target_id=g.target_id AND a.request_digest=g.request_digest
  AND a.started_at=g.requested_at AND a.expires_at=g.expires_at
  AND a.approval_command_id IS NULL AND a.approver_id IS NULL
  AND a.approver_version IS NULL AND a.approver_authority_version IS NULL
  AND a.activation_command_id ~ '^[A-Za-z0-9_-]{21}[AQgw]$'
  AND a.activation_command_id<>'AAAAAAAAAAAAAAAAAAAAAA' AND a.activation_command_id<>g.grant_id
 END,
 EXISTS(SELECT 1 FROM identity_impersonation.approvals p WHERE p.tenant_id=g.tenant_id AND p.grant_id=g.grant_id),
 EXISTS(SELECT 1 FROM identity_impersonation.denials d WHERE d.tenant_id=g.tenant_id AND d.grant_id=g.grant_id),
 r.grant_id IS NOT NULL,
 CASE WHEN r.grant_id IS NULL THEN true ELSE
  r.requester_id=g.requester_id AND r.target_id=g.target_id AND r.request_digest=g.request_digest
  AND r.revoker_id<>g.target_id
  AND r.command_id ~ '^[A-Za-z0-9_-]{21}[AQgw]$'
  AND r.command_id<>'AAAAAAAAAAAAAAAAAAAAAA'
  AND r.command_id<>g.grant_id AND r.command_id<>a.activation_command_id
  AND r.before_version=1 AND r.after_version=2
  AND r.revoked_at>=a.started_at AND isfinite(r.revoked_at)
  AND r.revoked_at<'10000-01-01 00:00:00+00'::timestamptz
 END,
 s.grant_id IS NOT NULL,
 CASE WHEN s.grant_id IS NULL THEN true ELSE
  s.actor_id=g.requester_id AND s.target_id=g.target_id AND s.activation_command_id=a.activation_command_id
  AND s.command_id ~ '^[A-Za-z0-9_-]{21}[AQgw]$'
  AND s.command_id<>'AAAAAAAAAAAAAAAAAAAAAA'
  AND s.command_id<>g.grant_id AND s.command_id<>a.activation_command_id
  AND s.stopped_at>=a.started_at AND s.stopped_at<a.expires_at
 END
 FROM identity_impersonation.grants g
 LEFT JOIN identity_impersonation.active_grants a ON a.tenant_id=g.tenant_id AND a.grant_id=g.grant_id
 LEFT JOIN identity_impersonation.revocations r ON r.tenant_id=g.tenant_id AND r.grant_id=g.grant_id
 LEFT JOIN identity_impersonation.stops s ON s.tenant_id=g.tenant_id AND s.grant_id=g.grant_id`

const directQuorumSnapshotSQL = directQuorumSnapshotProjectionSQL + `
 WHERE g.tenant_id=$1 AND g.grant_id=$2`

type directQuorumSnapshot struct {
	requester, target          string
	requestedAt, expiresAt     time.Time
	state                      string
	version, required          int16
	intentValid                bool
	activeState                sql.NullString
	activeVersion              sql.NullInt16
	startedAt, activeExpiresAt sql.NullTime
	activeBound                bool
	approved, denied           bool
	revoked, revocationBound   bool
	stopped, stopBound         bool
}

func loadDirectQuorumSnapshot(ctx context.Context, pool *database.Pool, tenant identity.TenantID, grant impersonation.GrantID, now time.Time) (quorumObservation, error) {
	if ctx == nil || pool == nil || pool.Raw() == nil || !validStoredGrantKey(tenant, grant) || now.IsZero() {
		return quorumObservation{}, invalidStorageInput()
	}
	bounded, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	rows, err := pool.Raw().Query(bounded, directQuorumSnapshotSQL, string(tenant), string(grant))
	if err != nil {
		return quorumObservation{}, storageReadError(bounded)
	}
	return decodeDirectQuorumSnapshot(bounded, rows, grant, now)
}

func decodeDirectQuorumSnapshot(ctx context.Context, rows storedGrantRows, grant impersonation.GrantID, now time.Time) (quorumObservation, error) {
	defer rows.Close()
	if ctx == nil || now.IsZero() {
		return quorumObservation{}, invalidStorageInput()
	}
	if !rows.Next() {
		if rows.Err() != nil || ctx.Err() != nil {
			return quorumObservation{}, storageReadError(ctx)
		}
		return quorumObservation{}, identity.ForbiddenError{}
	}
	var snapshot directQuorumSnapshot
	err := rows.Scan(&snapshot.requester, &snapshot.target, &snapshot.requestedAt, &snapshot.expiresAt,
		&snapshot.state, &snapshot.version, &snapshot.required, &snapshot.intentValid,
		&snapshot.activeState, &snapshot.activeVersion, &snapshot.startedAt, &snapshot.activeExpiresAt, &snapshot.activeBound,
		&snapshot.approved, &snapshot.denied, &snapshot.revoked, &snapshot.revocationBound, &snapshot.stopped, &snapshot.stopBound)
	if err != nil || rows.Next() || rows.Err() != nil || ctx.Err() != nil {
		return quorumObservation{}, storageReadError(ctx)
	}
	return snapshot.result(grant, now)
}

func (s directQuorumSnapshot) result(grant impersonation.GrantID, now time.Time) (quorumObservation, error) {
	s.requestedAt, s.expiresAt = s.requestedAt.UTC(), s.expiresAt.UTC()
	s.startedAt.Time, s.activeExpiresAt.Time = s.startedAt.Time.UTC(), s.activeExpiresAt.Time.UTC()
	if !validStorageID(s.requester) || !validStorageID(s.target) || s.requester == s.target ||
		s.required != 0 || s.state != string(impersonation.StatusRequested) || s.version != 1 || !s.intentValid ||
		!storageExactTime(s.requestedAt) || !storageExactTime(s.expiresAt) || !s.expiresAt.After(s.requestedAt) ||
		s.expiresAt.Sub(s.requestedAt) > impersonation.MaximumDuration || !s.activeBound ||
		!s.activeState.Valid || !s.activeVersion.Valid || !s.startedAt.Valid || !s.activeExpiresAt.Valid ||
		!s.startedAt.Time.Equal(s.requestedAt) || !s.activeExpiresAt.Time.Equal(s.expiresAt) ||
		s.approved || s.denied || !s.revocationBound || !s.stopBound {
		return quorumObservation{}, identity.UnavailableError{}
	}
	// now is the application clock; startedAt and a stored expiry were
	// written on database time, so they are judged at identity.DeadlineInstant.
	at, err := identity.DeadlineInstant(now, s.startedAt.Time)
	if err != nil {
		return quorumObservation{}, identity.UnavailableError{}
	}
	status := impersonation.Status(s.activeState.String)
	switch status {
	case impersonation.StatusActive:
		if s.activeVersion.Int16 != 1 || s.stopped || s.revoked {
			return quorumObservation{}, identity.UnavailableError{}
		}
		if !at.Before(s.expiresAt) {
			status = impersonation.StatusExpired
		}
	case impersonation.StatusStopped:
		if s.activeVersion.Int16 != 2 || !s.stopped || s.revoked {
			return quorumObservation{}, identity.UnavailableError{}
		}
	case impersonation.StatusRevoked:
		if s.activeVersion.Int16 != 2 || !s.revoked || s.stopped {
			return quorumObservation{}, identity.UnavailableError{}
		}
	case impersonation.StatusExpired:
		if _, err := identity.DeadlineInstant(now, s.expiresAt); err != nil || s.activeVersion.Int16 != 2 || s.stopped || s.revoked {
			return quorumObservation{}, identity.UnavailableError{}
		}
	default:
		return quorumObservation{}, identity.UnavailableError{}
	}
	// Natural expiry changes the observed status, not the retained version.
	version, err := storedVersion(s.activeVersion.Int16)
	if err != nil {
		return quorumObservation{}, err
	}
	return quorumObservation{
		QuorumResult: QuorumResult{GrantID: grant, RequiredApprovals: 0, Approvals: []QuorumApproval{}, Status: status},
		version:      version,
	}, nil
}
