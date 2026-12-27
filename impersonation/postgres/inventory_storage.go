package impersonationpostgres

import (
	"context"
	"database/sql"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/impersonation"
	"github.com/jackc/pgx/v5"
)

// The materialized primary-key page bounds all history reads before their
// joins. OFFSET 0 keeps the LATERAL history probe keyed to each page member,
// rather than letting a flattened join scan unrelated tenant history.
const grantInventoryPageSQL = `WITH inventory_page AS MATERIALIZED (
 SELECT tenant_id,grant_id FROM identity_impersonation.grants
 WHERE tenant_id=$1 AND grant_id>$2 COLLATE "C"
 ORDER BY grant_id COLLATE "C" LIMIT $3
)`

const grantInventoryActorPageSQL = `WITH inventory_page AS MATERIALIZED (
 SELECT tenant_id,grant_id FROM identity_impersonation.grants
 WHERE tenant_id=$1 AND requester_id=$4 AND grant_id>$2 COLLATE "C"
 ORDER BY grant_id COLLATE "C" LIMIT $3
)`

const grantInventoryTargetPageSQL = `WITH inventory_page AS MATERIALIZED (
 SELECT tenant_id,grant_id FROM identity_impersonation.grants
 WHERE tenant_id=$1 AND target_id=$4 AND grant_id>$2 COLLATE "C"
 ORDER BY grant_id COLLATE "C" LIMIT $3
)`

const fixedGrantInventorySnapshotSQL = `
 SELECT inventory_page.grant_id,'fixed'::text,
 snapshot.requester_id,snapshot.target_id,snapshot.requested_at,snapshot.grant_expires_at,
 snapshot.started_at,snapshot.child_expires_at,snapshot.*
 FROM inventory_page CROSS JOIN LATERAL (`

const grantInventoryProbeSQL = `
 WHERE g.tenant_id=inventory_page.tenant_id AND g.grant_id=inventory_page.grant_id`

const grantInventoryOrderSQL = `
 OFFSET 0) snapshot ORDER BY inventory_page.grant_id COLLATE "C"`

const fixedGrantInventorySQL = grantInventoryPageSQL + fixedGrantInventorySnapshotSQL + quorumSnapshotProjectionSQL + grantInventoryProbeSQL + grantInventoryOrderSQL
const fixedGrantInventoryByActorSQL = grantInventoryActorPageSQL + fixedGrantInventorySnapshotSQL + quorumSnapshotProjectionSQL + grantInventoryProbeSQL + grantInventoryOrderSQL
const fixedGrantInventoryByTargetSQL = grantInventoryTargetPageSQL + fixedGrantInventorySnapshotSQL + quorumSnapshotProjectionSQL + grantInventoryProbeSQL + grantInventoryOrderSQL

// V10 migrates fixed-one approvals into the positive ordinal history. V12
// additionally permits zero-threshold rows without deleting that history, so
// both upgraded profiles select each row's own retained lifecycle decoder.
const mixedGrantInventoryPageSQL = `WITH inventory_page AS MATERIALIZED (
 SELECT tenant_id,grant_id,required_approvals FROM identity_impersonation.grants
 WHERE tenant_id=$1 AND grant_id>$2 COLLATE "C"
 ORDER BY grant_id COLLATE "C" LIMIT $3
)`

const mixedGrantInventoryActorPageSQL = `WITH inventory_page AS MATERIALIZED (
 SELECT tenant_id,grant_id,required_approvals FROM identity_impersonation.grants
 WHERE tenant_id=$1 AND requester_id=$4 AND grant_id>$2 COLLATE "C"
 ORDER BY grant_id COLLATE "C" LIMIT $3
)`

const mixedGrantInventoryTargetPageSQL = `WITH inventory_page AS MATERIALIZED (
 SELECT tenant_id,grant_id,required_approvals FROM identity_impersonation.grants
 WHERE tenant_id=$1 AND target_id=$4 AND grant_id>$2 COLLATE "C"
 ORDER BY grant_id COLLATE "C" LIMIT $3
)`

const mixedGrantInventorySnapshotSQL = `
 SELECT inventory_page.grant_id,
 CASE WHEN inventory_page.required_approvals=0 THEN 'direct' ELSE 'positive' END,
 COALESCE(positive.requester_id,direct.requester_id),COALESCE(positive.target_id,direct.target_id),
 COALESCE(positive.requested_at,direct.requested_at),COALESCE(positive.grant_expires_at,direct.grant_expires_at),
 COALESCE(positive.started_at,direct.started_at),COALESCE(positive.child_expires_at,direct.child_expires_at),
 positive.*,direct.*
 FROM inventory_page
 LEFT JOIN LATERAL (` + configurableQuorumSnapshotProjectionSQL + grantInventoryProbeSQL + `
 AND inventory_page.required_approvals>0
 ORDER BY p.request_version,p.approver_id OFFSET 0) positive ON true
 LEFT JOIN LATERAL (` + directQuorumSnapshotProjectionSQL + grantInventoryProbeSQL + `
 AND inventory_page.required_approvals=0 OFFSET 0) direct ON true
 ORDER BY inventory_page.grant_id COLLATE "C",positive.request_version,positive.approver_id`

const mixedGrantInventorySQL = mixedGrantInventoryPageSQL + mixedGrantInventorySnapshotSQL
const mixedGrantInventoryByActorSQL = mixedGrantInventoryActorPageSQL + mixedGrantInventorySnapshotSQL
const mixedGrantInventoryByTargetSQL = mixedGrantInventoryTargetPageSQL + mixedGrantInventorySnapshotSQL

func (s *Service) readGrantInventory(ctx context.Context, tenant identity.TenantID, after impersonation.GrantID, limit int, now time.Time) ([]impersonation.GrantInventoryEntry, error) {
	return s.readFilteredGrantInventory(ctx, tenant, after, limit, now, inventoryFilter{})
}

func (s *Service) readFilteredGrantInventory(ctx context.Context, tenant identity.TenantID, after impersonation.GrantID, limit int, now time.Time, filter inventoryFilter) ([]impersonation.GrantInventoryEntry, error) {
	if s == nil || ctx == nil || s.pool == nil || s.pool.Raw() == nil || !s.denial ||
		!validStorageID(string(tenant)) || after != "" && !validStoredGrantKey(tenant, after) || limit < 1 || limit > 101 || now.IsZero() ||
		filter.actorID != "" && filter.targetID != "" ||
		filter.actorID != "" && !validStorageID(string(filter.actorID)) || filter.targetID != "" && !validStorageID(string(filter.targetID)) {
		return nil, invalidStorageInput()
	}
	status, err := s.statusProjections(ctx, s.pool.Raw())
	if err != nil {
		return nil, err
	}
	query := fixedGrantInventorySQL
	if filter.actorID != "" {
		query = fixedGrantInventoryByActorSQL
	} else if filter.targetID != "" {
		query = fixedGrantInventoryByTargetSQL
	}
	switch s.quorumMode {
	case configurableApprovalStorage, directStartStorage:
		query = mixedGrantInventorySQL
		if filter.actorID != "" {
			query = mixedGrantInventoryByActorSQL
		} else if filter.targetID != "" {
			query = mixedGrantInventoryByTargetSQL
		}
		if status {
			query = mixedStatusInventorySQL
			if filter.actorID != "" {
				query = mixedStatusInventoryByActorSQL
			} else if filter.targetID != "" {
				query = mixedStatusInventoryByTargetSQL
			}
		}
	case singleApprovalStorage:
		if status {
			query = statusRevocationInventorySQL
			if filter.actorID != "" {
				query = statusRevocationInventoryByActorSQL
			} else if filter.targetID != "" {
				query = statusRevocationInventoryByTargetSQL
			}
		}
	default:
		return nil, invalidStorageInput()
	}
	bounded, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	args := []any{string(tenant), string(after), limit}
	if filter.actorID != "" {
		args = append(args, string(filter.actorID))
	} else if filter.targetID != "" {
		args = append(args, string(filter.targetID))
	}
	rows, err := s.pool.Raw().Query(bounded, query, args...)
	if err != nil {
		return nil, storageReadError(bounded)
	}
	defer rows.Close()
	entries := make([]impersonation.GrantInventoryEntry, 0, limit)
	ready := rows.Next()
	for ready {
		key := impersonation.GrantID(string(rows.RawValues()[0]))
		if !validStoredGrantKey(tenant, key) || key <= after || len(entries) >= limit ||
			len(entries) > 0 && key <= entries[len(entries)-1].GrantID {
			return nil, storageReadError(bounded)
		}
		group := &inventoryGrantRows{rows: rows, grant: key, profile: string(rows.RawValues()[1]), first: true}
		observation, err := decodeInventoryGrant(bounded, group, now)
		if err != nil {
			return nil, err
		}
		entry := group.entry
		entry.GrantID, entry.Status, entry.Version = key, observation.Status, observation.version
		if group.startedAt.Valid {
			entry.Child = &impersonation.DerivedSessionMetadata{StartedAt: group.startedAt.Time.UTC(), ExpiresAt: group.expiresAt.Time.UTC()}
		}
		entries = append(entries, entry)
		ready = group.nextGrant
	}
	if rows.Err() != nil || bounded.Err() != nil {
		return nil, storageReadError(bounded)
	}
	return entries, nil
}

func decodeInventoryGrant(ctx context.Context, rows *inventoryGrantRows, now time.Time) (quorumObservation, error) {
	switch rows.profile {
	case "positive":
		return decodeConfigurableQuorumSnapshot(ctx, rows, rows.grant, now)
	case "direct":
		return decodeDirectQuorumSnapshot(ctx, rows, rows.grant, now)
	case "fixed":
		if !rows.Next() {
			return quorumObservation{}, storageReadError(ctx)
		}
		var snapshot quorumSnapshot
		if err := snapshot.scan(rows); err != nil || rows.Next() || rows.Err() != nil || ctx.Err() != nil {
			return quorumObservation{}, storageReadError(ctx)
		}
		return snapshot.observation(rows.grant, now)
	default:
		return quorumObservation{}, storageReadError(ctx)
	}
}

// Each decoder sees only its current grant while the page retains ownership
// of the one network result. A decoder's Close must not discard later grants.
type inventoryGrantRows struct {
	rows                 pgx.Rows
	grant                impersonation.GrantID
	profile              string
	first, nextGrant     bool
	entry                impersonation.GrantInventoryEntry
	startedAt, expiresAt sql.NullTime
}

func (r *inventoryGrantRows) Next() bool {
	if r.first {
		r.first = false
		return true
	}
	if r.nextGrant || !r.rows.Next() {
		return false
	}
	if string(r.rows.RawValues()[0]) != string(r.grant) {
		r.nextGrant = true
		return false
	}
	return true
}

func (r *inventoryGrantRows) Scan(dest ...any) error {
	var grant, profile string
	prefix := []any{&grant, &profile, &r.entry.ActorID, &r.entry.TargetID, &r.entry.RequestedAt, &r.entry.GrantExpiresAt, &r.startedAt, &r.expiresAt}
	// Preserve each original decoder's projection positions. The inactive
	// LATERAL side is NULL and deliberately ignored, never reinterpreted.
	const positiveColumns, directColumns = 28, 19
	switch r.profile {
	case "positive":
		dest = append(dest, make([]any, directColumns)...)
	case "direct":
		dest = append(make([]any, positiveColumns), dest...)
	}
	if err := r.rows.Scan(append(prefix, dest...)...); err != nil {
		return err
	}
	r.entry.RequestedAt, r.entry.GrantExpiresAt = r.entry.RequestedAt.UTC(), r.entry.GrantExpiresAt.UTC()
	return nil
}

func (r *inventoryGrantRows) Err() error { return r.rows.Err() }
func (*inventoryGrantRows) Close()       {}
