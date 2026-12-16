package impersonationpostgres

import (
	"context"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/impersonation"
	kernel "github.com/faustbrian/go-identity/postgres"
	database "github.com/faustbrian/go-postgres"
)

type configurableGrantRecord struct {
	grantRecord
	requiredApprovals int
	status            impersonation.Status
}

// V10 bounds the same-grant history to 32 unique ordinals. The aggregate
// verifies that the persisted version describes a contiguous decision prefix,
// not merely a count that could conceal a missing or future ordinal.
const configurableGrantSelectSQL = `SELECT
 g.tenant_id,g.grant_id,g.requester_id,g.target_id,g.request_digest,g.encrypted_payload,
 g.requested_at,g.expires_at,g.version,g.required_approvals,g.state,
 decisions.count,decisions.first_version,decisions.last_version
 FROM identity_impersonation.grants g
 JOIN LATERAL (
  SELECT count(*) AS count,coalesce(min(a.request_version),0) AS first_version,
   coalesce(max(a.request_version),0) AS last_version
  FROM identity_impersonation.approvals a
  WHERE a.tenant_id=g.tenant_id AND a.grant_id=g.grant_id
 ) decisions ON true
 WHERE g.tenant_id=$1 AND g.grant_id=$2`

const configurableGrantInsertSQL = `INSERT INTO identity_impersonation.grants
 (tenant_id,grant_id,requester_id,target_id,request_digest,encrypted_payload,
 requested_at,expires_at,state,version,required_approvals)
 VALUES($1,$2,$3,$4,$5,$6,$7,$8,'pending_approval',1,$9)
 ON CONFLICT DO NOTHING`

// The exact pending CAS and its decision append share one statement and Work.
// A conflict returns no appended row; the caller must abort Work on that error,
// including when an append conflict follows an otherwise successful CAS.
const configurableGrantApproveSQL = `WITH accepted AS (
 UPDATE identity_impersonation.grants g
 SET state=CASE WHEN g.version=g.required_approvals THEN 'approved' ELSE 'pending_approval' END,
  version=g.version+1
 WHERE g.tenant_id=$1 AND g.grant_id=$2 AND g.requester_id=$3 AND g.target_id=$4
  AND g.request_digest=$5 AND g.requested_at=$6 AND g.expires_at=$7
  AND g.requested_at<=$8 AND g.expires_at>$8
  AND $9<>g.requester_id AND $9<>g.target_id AND $11<>g.grant_id
  AND g.state='pending_approval' AND g.version=$12 AND g.required_approvals=$13
  AND g.version BETWEEN 1 AND g.required_approvals AND g.encrypted_payload=$14
  AND (SELECT count(*)=g.version-1
    AND coalesce(min(a.request_version),1)=1 AND coalesce(max(a.request_version),0)=g.version-1
   FROM identity_impersonation.approvals a WHERE a.tenant_id=g.tenant_id AND a.grant_id=g.grant_id)
  AND NOT EXISTS (SELECT 1 FROM identity_impersonation.approvals a
   WHERE a.tenant_id=g.tenant_id AND a.grant_id=g.grant_id AND a.approver_id=$9)
  AND NOT EXISTS (SELECT 1 FROM identity_impersonation.approvals a
   WHERE a.tenant_id=g.tenant_id AND a.command_id=$11)
 RETURNING g.tenant_id,g.grant_id,g.requester_id,g.target_id,g.request_digest
)
INSERT INTO identity_impersonation.approvals
 (tenant_id,grant_id,requester_id,target_id,request_digest,approver_id,
 encrypted_payload,decided_at,command_id,request_version)
 SELECT tenant_id,grant_id,requester_id,target_id,request_digest,$9,$10,$8,$11,$12 FROM accepted
 ON CONFLICT DO NOTHING`

func observeConfigurableGrant(ctx context.Context, pool *database.Pool, tenant identity.TenantID, id impersonation.GrantID) (configurableGrantRecord, error) {
	if ctx == nil || pool == nil || pool.Raw() == nil || !validStoredGrantKey(tenant, id) {
		return configurableGrantRecord{}, invalidStorageInput()
	}
	bounded, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	rows, err := pool.Raw().Query(bounded, configurableGrantSelectSQL, string(tenant), string(id))
	if err != nil {
		return configurableGrantRecord{}, storageReadError(bounded)
	}
	return decodeConfigurableGrant(bounded, rows, tenant, id)
}

func lockConfigurableGrant(ctx context.Context, w kernel.Work, tenant identity.TenantID, id impersonation.GrantID) (configurableGrantRecord, error) {
	if ctx == nil || !validStoredGrantKey(tenant, id) {
		return configurableGrantRecord{}, invalidStorageInput()
	}
	rows, err := w.Query(ctx, configurableGrantSelectSQL+" FOR UPDATE OF g", string(tenant), string(id))
	if err != nil {
		return configurableGrantRecord{}, err
	}
	return decodeConfigurableGrant(ctx, rows, tenant, id)
}

func decodeConfigurableGrant(ctx context.Context, rows storedGrantRows, tenant identity.TenantID, id impersonation.GrantID) (configurableGrantRecord, error) {
	defer rows.Close()
	if !rows.Next() {
		if rows.Err() != nil || ctx.Err() != nil {
			return configurableGrantRecord{}, storageReadError(ctx)
		}
		return configurableGrantRecord{}, impersonation.ErrConflict
	}
	var storedTenant, storedID, requester, target, status string
	var digest []byte
	var version, required int16
	var count int64
	var first, last int32
	var g configurableGrantRecord
	if err := rows.Scan(&storedTenant, &storedID, &requester, &target, &digest, &g.payload,
		&g.requestedAt, &g.expiresAt, &version, &required, &status, &count, &first, &last); err != nil {
		return configurableGrantRecord{}, storageReadError(ctx)
	}
	if len(digest) != len(g.digest) || version < 1 || required < 1 || required > 32 {
		return configurableGrantRecord{}, identity.UnavailableError{}
	}
	g.tenant, g.id = identity.TenantID(storedTenant), impersonation.GrantID(storedID)
	g.requester, g.target = identity.UserID(requester), identity.UserID(target)
	copy(g.digest[:], digest)
	g.version, g.requiredApprovals, g.status = uint64(version), int(required), impersonation.Status(status)
	g.requestedAt, g.expiresAt = g.requestedAt.UTC(), g.expiresAt.UTC()
	if rows.Next() || rows.Err() != nil || ctx.Err() != nil {
		return configurableGrantRecord{}, storageReadError(ctx)
	}
	if g.tenant != tenant || g.id != id || !validConfigurableGrant(g) || count != int64(version)-1 {
		return configurableGrantRecord{}, identity.UnavailableError{}
	}
	if count == 0 {
		if first != 0 || last != 0 {
			return configurableGrantRecord{}, identity.UnavailableError{}
		}
	} else if first != 1 || int64(last) != count {
		return configurableGrantRecord{}, identity.UnavailableError{}
	}
	return g, nil
}

func validConfigurableGrant(g configurableGrantRecord) bool {
	if g.requiredApprovals < 1 || g.requiredApprovals > 32 || g.version < 1 || g.version > uint64(g.requiredApprovals)+1 {
		return false
	}
	// Retain every base invariant while replacing only v1's fixed-one version
	// bound with the v10 threshold/state relationship below.
	base := g.grantRecord
	base.version = 1
	if !validStoredGrant(base) {
		return false
	}
	if g.version <= uint64(g.requiredApprovals) {
		return g.status == impersonation.StatusPendingApproval
	}
	return g.status == impersonation.StatusApproved
}

func insertConfigurableGrant(ctx context.Context, w kernel.Work, g configurableGrantRecord) error {
	if ctx == nil || !validConfigurableGrant(g) || g.version != 1 || g.status != impersonation.StatusPendingApproval {
		return invalidStorageInput()
	}
	args := append(grantInsertArgs(g.grantRecord), countArgument(g.requiredApprovals))
	count, err := w.Exec(ctx, configurableGrantInsertSQL, args...)
	if err != nil {
		return err
	}
	if count != 1 {
		return identity.ConflictError{CommandID: identity.CommandID(g.id)}
	}
	return nil
}

func saveConfigurableApproval(ctx context.Context, w kernel.Work, g configurableGrantRecord, a approvalRecord) error {
	_, commandErr := identity.ParseCommandID(string(a.commandID))
	if ctx == nil || commandErr != nil || !validConfigurableGrant(g) || !validStorageID(string(a.approver)) || len(a.payload) == 0 || len(a.payload) > maxStoredPayloadBytes || !storageExactTime(a.decidedAt) {
		return invalidStorageInput()
	}
	approvals, ok := approvalsVersion(g.requiredApprovals)
	if !ok || g.status != impersonation.StatusPendingApproval || g.version > approvals || string(a.commandID) == string(g.id) || a.approver == g.requester || a.approver == g.target || a.decidedAt.Before(g.requestedAt) {
		return identity.ConflictError{CommandID: a.commandID}
	}
	if !a.decidedAt.Before(g.expiresAt) {
		return impersonation.ErrExpired
	}
	args := append(grantApprovalArgs(g.grantRecord, a), versionArgument(g.version), countArgument(g.requiredApprovals), g.payload)
	count, err := w.Exec(ctx, configurableGrantApproveSQL, args...)
	if err != nil {
		return err
	}
	if count != 1 {
		return identity.ConflictError{CommandID: a.commandID}
	}
	return nil
}
