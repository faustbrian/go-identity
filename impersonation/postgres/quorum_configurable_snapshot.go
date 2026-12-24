package impersonationpostgres

import (
	"context"
	"database/sql"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/impersonation"
	database "github.com/faustbrian/go-postgres"
)

// V10 bounds ordinals to 1..32 and indexes (tenant,grant,request_version).
// Keep one extra row as a corruption sentinel rather than silently truncating
// an invalid history. All joins and marker probes address the exact grant.
const configurableQuorumSnapshotProjectionSQL = `SELECT
 g.requester_id,g.target_id,g.requested_at,g.expires_at AS grant_expires_at,g.state,g.version,g.required_approvals,
 octet_length(g.request_digest)=32,
 a.grant_id IS NOT NULL,a.state,a.version,a.started_at,a.expires_at AS child_expires_at,
 CASE WHEN a.grant_id IS NULL THEN true ELSE
  a.actor_id=g.requester_id AND a.target_id=g.target_id AND a.request_digest=g.request_digest
  AND a.activation_command_id<>g.grant_id AND a.activation_command_id<>a.approval_command_id
  AND EXISTS (SELECT 1 FROM identity_impersonation.approvals anchor
   WHERE anchor.tenant_id=g.tenant_id AND anchor.grant_id=g.grant_id AND anchor.request_version=g.required_approvals
   AND anchor.command_id=a.approval_command_id AND anchor.approver_id=a.approver_id)
 END,
 d.grant_id IS NOT NULL,d.after_version,
 CASE WHEN d.grant_id IS NULL THEN true ELSE
  d.requester_id=g.requester_id AND d.target_id=g.target_id AND d.request_digest=g.request_digest
  AND d.denier_id<>g.requester_id AND d.denier_id<>g.target_id AND d.command_id<>g.grant_id
  AND d.before_version=g.version AND d.after_version=d.before_version+1
  AND d.denied_at>=g.requested_at AND d.denied_at<g.expires_at
 END,
 r.grant_id IS NOT NULL,r.after_version,
 CASE WHEN r.grant_id IS NULL THEN true ELSE
  r.requester_id=g.requester_id AND r.target_id=g.target_id AND r.request_digest=g.request_digest
  AND r.revoker_id<>g.target_id AND r.command_id<>g.grant_id
  AND r.before_version=CASE WHEN a.grant_id IS NULL THEN g.version ELSE g.required_approvals+2 END
  AND r.after_version=r.before_version+1 AND r.revoked_at>=g.requested_at
  AND (a.grant_id IS NULL OR (r.revoked_at>=a.started_at AND r.command_id<>a.activation_command_id))
 END,
 s.grant_id IS NOT NULL,
 CASE WHEN s.grant_id IS NULL THEN true ELSE
  s.actor_id=g.requester_id AND s.target_id=g.target_id AND s.activation_command_id=a.activation_command_id
  AND s.command_id<>g.grant_id AND s.command_id<>a.activation_command_id
  AND s.stopped_at>=a.started_at AND s.stopped_at<a.expires_at
 END,
 p.grant_id IS NOT NULL,p.command_id,p.approver_id,p.decided_at,p.request_version,
 CASE WHEN p.grant_id IS NULL THEN true ELSE
  p.requester_id=g.requester_id AND p.target_id=g.target_id AND p.request_digest=g.request_digest
 END
 FROM identity_impersonation.grants g
 LEFT JOIN identity_impersonation.active_grants a ON a.tenant_id=g.tenant_id AND a.grant_id=g.grant_id
 LEFT JOIN identity_impersonation.denials d ON d.tenant_id=g.tenant_id AND d.grant_id=g.grant_id
 LEFT JOIN identity_impersonation.revocations r ON r.tenant_id=g.tenant_id AND r.grant_id=g.grant_id
 LEFT JOIN identity_impersonation.stops s ON s.tenant_id=g.tenant_id AND s.grant_id=g.grant_id
 LEFT JOIN LATERAL (
  SELECT grant_id,command_id,approver_id,decided_at,request_version,requester_id,target_id,request_digest
  FROM identity_impersonation.approvals
  WHERE tenant_id=g.tenant_id AND grant_id=g.grant_id
  ORDER BY request_version,approver_id LIMIT 33
 ) p ON true`

const configurableQuorumSnapshotSQL = configurableQuorumSnapshotProjectionSQL + `
 WHERE g.tenant_id=$1 AND g.grant_id=$2
 ORDER BY p.request_version,p.approver_id`

type configurableQuorumGrantSnapshot struct {
	requester, target                                    string
	requestedAt, expiresAt                               time.Time
	state                                                string
	version, required                                    int16
	digestValid                                          bool
	active, denied, revoked                              bool
	stopped                                              bool
	activeState                                          sql.NullString
	activeVersion                                        sql.NullInt16
	deniedVersion, revokedVersion                        sql.NullInt16
	startedAt, activeExpiresAt                           sql.NullTime
	activeBound, denialBound, revocationBound, stopBound bool
}

type configurableQuorumApprovalSnapshot struct {
	present             bool
	commandID, approver sql.NullString
	decidedAt           sql.NullTime
	ordinal             sql.NullInt16
	bound               bool
}

func loadConfigurableQuorumSnapshot(ctx context.Context, pool *database.Pool, tenant identity.TenantID, grant impersonation.GrantID, now time.Time) (quorumObservation, error) {
	if ctx == nil || pool == nil || !validStoredGrantKey(tenant, grant) || now.IsZero() {
		return quorumObservation{}, invalidStorageInput()
	}
	bounded, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	rows, err := pool.Raw().Query(bounded, configurableQuorumSnapshotSQL, string(tenant), string(grant))
	if err != nil {
		return quorumObservation{}, storageReadError(bounded)
	}
	return decodeConfigurableQuorumSnapshot(bounded, rows, grant, now)
}

func decodeConfigurableQuorumSnapshot(ctx context.Context, rows storedGrantRows, grant impersonation.GrantID, now time.Time) (quorumObservation, error) {
	defer rows.Close()
	result := quorumObservation{QuorumResult: QuorumResult{GrantID: grant, Approvals: []QuorumApproval{}}}
	var snapshot configurableQuorumGrantSnapshot
	seen := false
	commands := make(map[string]struct{})
	approvers := make(map[identity.UserID]struct{})
	for rows.Next() {
		var current configurableQuorumGrantSnapshot
		var approval configurableQuorumApprovalSnapshot
		err := rows.Scan(&current.requester, &current.target, &current.requestedAt, &current.expiresAt,
			&current.state, &current.version, &current.required, &current.digestValid,
			&current.active, &current.activeState, &current.activeVersion, &current.startedAt, &current.activeExpiresAt, &current.activeBound,
			&current.denied, &current.deniedVersion, &current.denialBound, &current.revoked, &current.revokedVersion, &current.revocationBound, &current.stopped, &current.stopBound,
			&approval.present, &approval.commandID, &approval.approver, &approval.decidedAt, &approval.ordinal, &approval.bound)
		if err != nil {
			return quorumObservation{}, storageReadError(ctx)
		}
		current.requestedAt, current.expiresAt = current.requestedAt.UTC(), current.expiresAt.UTC()
		current.startedAt.Time, current.activeExpiresAt.Time = current.startedAt.Time.UTC(), current.activeExpiresAt.Time.UTC()
		if !current.valid() || seen && current != snapshot {
			return quorumObservation{}, storageReadError(ctx)
		}
		if !seen {
			snapshot = current
			seen = true
			result.RequiredApprovals = int(snapshot.required)
		}
		if !approval.present {
			if len(result.Approvals) != 0 || approval.commandID.Valid || approval.approver.Valid || approval.decidedAt.Valid || approval.ordinal.Valid || !approval.bound {
				return quorumObservation{}, storageReadError(ctx)
			}
			continue
		}
		if len(result.Approvals) >= int(snapshot.required) || !approval.valid(snapshot, grant, len(result.Approvals)+1) {
			return quorumObservation{}, storageReadError(ctx)
		}
		approver := identity.UserID(approval.approver.String)
		if _, duplicate := commands[approval.commandID.String]; duplicate {
			return quorumObservation{}, storageReadError(ctx)
		}
		if _, duplicate := approvers[approver]; duplicate {
			return quorumObservation{}, storageReadError(ctx)
		}
		commands[approval.commandID.String] = struct{}{}
		approvers[approver] = struct{}{}
		result.Approvals = append(result.Approvals, QuorumApproval{ApproverID: approver, DecidedAt: approval.decidedAt.Time.UTC()})
	}
	if rows.Err() != nil || ctx.Err() != nil {
		return quorumObservation{}, storageReadError(ctx)
	}
	if !seen {
		return quorumObservation{}, identity.ForbiddenError{}
	}
	count := len(result.Approvals)
	if int(snapshot.version) != count+1 {
		return quorumObservation{}, identity.UnavailableError{}
	}
	switch impersonation.Status(snapshot.state) {
	case impersonation.StatusPendingApproval:
		if count >= result.RequiredApprovals {
			return quorumObservation{}, identity.UnavailableError{}
		}
	case impersonation.StatusApproved:
		if count != result.RequiredApprovals {
			return quorumObservation{}, identity.UnavailableError{}
		}
	default:
		return quorumObservation{}, identity.UnavailableError{}
	}
	status, version, ok := snapshot.projectStatus(now)
	if !ok {
		return quorumObservation{}, identity.UnavailableError{}
	}
	result.Status = status
	result.version = version
	return result, nil
}

func (g configurableQuorumGrantSnapshot) valid() bool {
	if !validStorageID(g.requester) || !validStorageID(g.target) || g.requester == g.target || !g.digestValid ||
		!storageExactTime(g.requestedAt) || !storageExactTime(g.expiresAt) || g.expiresAt.Sub(g.requestedAt) != impersonation.ApprovalLifetime ||
		g.required < 1 || g.required > 32 || g.version < 1 || g.version > g.required+1 {
		return false
	}
	return true
}

func (g configurableQuorumGrantSnapshot) projectStatus(now time.Time) (impersonation.Status, uint64, bool) {
	if !g.activeBound || !g.denialBound || !g.revocationBound || !g.stopBound ||
		g.required < 1 || g.required > 32 || g.version < 1 || g.version > g.required+1 ||
		g.deniedVersion.Valid != g.denied || g.revokedVersion.Valid != g.revoked {
		return "", 0, false
	}
	if g.denied && g.deniedVersion.Int16 != g.version+1 {
		return "", 0, false
	}
	if g.revoked {
		predecessor := g.version
		if g.active {
			predecessor = g.required + 2
		}
		if g.revokedVersion.Int16 != predecessor+1 {
			return "", 0, false
		}
	}
	status := impersonation.Status(g.state)
	if !g.active {
		if g.stopped || g.activeState.Valid || g.activeVersion.Valid || g.startedAt.Valid || g.activeExpiresAt.Valid {
			return "", 0, false
		}
		if g.denied {
			if g.revoked || status != impersonation.StatusPendingApproval {
				return "", 0, false
			}
			return observedVersion(impersonation.StatusDenied, g.deniedVersion.Int16)
		}
		if g.revoked {
			return observedVersion(impersonation.StatusRevoked, g.revokedVersion.Int16)
		}
		if !now.Before(g.expiresAt) {
			return impersonation.StatusExpired, uint64(g.version), true
		}
		return status, uint64(g.version), true
	}
	if status != impersonation.StatusApproved || g.denied || !g.activeState.Valid || !g.activeVersion.Valid ||
		!g.startedAt.Valid || !g.activeExpiresAt.Valid || !storageExactTime(g.startedAt.Time) || !storageExactTime(g.activeExpiresAt.Time) ||
		g.startedAt.Time.Before(g.requestedAt) || !g.startedAt.Time.Before(g.expiresAt) ||
		!g.activeExpiresAt.Time.After(g.startedAt.Time) || g.activeExpiresAt.Time.Sub(g.startedAt.Time) > impersonation.MaximumDuration {
		return "", 0, false
	}
	activeVersion := g.required + 2
	// now is the application clock; startedAt and a stored expiry were
	// written on database time, so each is judged at identity.DeadlineInstant.
	switch impersonation.Status(g.activeState.String) {
	case impersonation.StatusActive:
		at, err := identity.DeadlineInstant(now, g.startedAt.Time)
		if err != nil || g.stopped || g.revoked || g.activeVersion.Int16 != activeVersion {
			return "", 0, false
		}
		if !at.Before(g.activeExpiresAt.Time) {
			return observedVersion(impersonation.StatusExpired, g.activeVersion.Int16)
		}
		return observedVersion(impersonation.StatusActive, g.activeVersion.Int16)
	case impersonation.StatusStopped:
		if !g.stopped || g.revoked || g.activeVersion.Int16 != activeVersion+1 {
			return "", 0, false
		}
		return observedVersion(impersonation.StatusStopped, g.activeVersion.Int16)
	case impersonation.StatusRevoked:
		if !g.revoked || g.stopped || g.activeVersion.Int16 != activeVersion+1 || g.activeVersion.Int16 != g.revokedVersion.Int16 {
			return "", 0, false
		}
		return observedVersion(impersonation.StatusRevoked, g.activeVersion.Int16)
	case impersonation.StatusExpired:
		if _, err := identity.DeadlineInstant(now, g.activeExpiresAt.Time); err != nil || g.stopped || g.revoked || g.activeVersion.Int16 != activeVersion+1 {
			return "", 0, false
		}
		return observedVersion(impersonation.StatusExpired, g.activeVersion.Int16)
	default:
		return "", 0, false
	}
}

func (a configurableQuorumApprovalSnapshot) valid(g configurableQuorumGrantSnapshot, grant impersonation.GrantID, ordinal int) bool {
	if !a.commandID.Valid || !a.approver.Valid || !a.decidedAt.Valid || !a.ordinal.Valid || !a.bound || int(a.ordinal.Int16) != ordinal {
		return false
	}
	_, err := identity.ParseCommandID(a.commandID.String)
	decidedAt := a.decidedAt.Time.UTC()
	return err == nil && a.commandID.String != string(grant) && validStorageID(a.approver.String) &&
		a.approver.String != g.requester && a.approver.String != g.target && storageExactTime(decidedAt) &&
		!decidedAt.Before(g.requestedAt) && decidedAt.Before(g.expiresAt)
}

// observedVersion reports a projected status with its stored version. A
// negative stored version is corrupt, so the projection is rejected.
func observedVersion(status impersonation.Status, version int16) (impersonation.Status, uint64, bool) {
	stored, err := storedVersion(version)
	if err != nil {
		return "", 0, false
	}
	return status, stored, true
}
