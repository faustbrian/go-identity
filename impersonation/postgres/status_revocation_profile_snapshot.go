package impersonationpostgres

import (
	"context"
	"strings"

	"github.com/jackc/pgx/v5"
)

// Status-origin revocation reaches configurable quorum and direct-start
// grants too, and leaves no ordinary revocation row. These selected
// projections decode such a grant as revoked at its status marker's version,
// validated against its original Kernel status source exactly as the
// fixed-one status projection does. They are derived from the default
// projections, which never reference the optional status tables.

// statusRevocationProvenanceSQL binds a marker to its original suspend or
// ban cascade; before is the marker's required predecessor version.
func statusRevocationProvenanceSQL(before string) string {
	return `r.grant_id IS NULL
  AND z.requester_id=g.requester_id AND z.target_id=g.target_id AND z.request_digest=g.request_digest
  AND z.before_version=` + before + `
  AND z.after_version=z.before_version+1 AND z.revoked_at>=g.requested_at
  AND (a.grant_id IS NULL OR z.revoked_at>=a.started_at)
  AND c.user_id=z.source_user_id AND c.command_id=z.source_command_id AND c.trigger_event_id=z.source_event_id
  AND c.aggregate_version=z.user_version AND c.authority_version=z.authority_version AND c.requested_at=z.revoked_at
  AND c.generation=1 AND c.operation IN ('identity.user.suspend','identity.admin.user-ban')
  AND c.trigger_event_type='identity.suspended.v1' AND c.trigger_schema_version=1`
}

// Fragments of the default projections that the status-aware variants
// rewrite; each occurs exactly once in its projection (see the derivation
// test).
const configurableRevocationFragment = ` r.grant_id IS NOT NULL,r.after_version,
 CASE WHEN r.grant_id IS NULL THEN true ELSE`

const directRevocationFragment = ` r.grant_id IS NOT NULL,
 CASE WHEN r.grant_id IS NULL THEN true ELSE`

const stopsJoinFragment = `
 LEFT JOIN identity_impersonation.stops s ON s.tenant_id=g.tenant_id AND s.grant_id=g.grant_id`

const statusRevocationJoinSQL = `
 LEFT JOIN identity_impersonation.status_revocations z ON z.tenant_id=g.tenant_id AND z.grant_id=g.grant_id
 LEFT JOIN identity.status_cascades c ON c.tenant_id=z.tenant_id AND c.cascade_id=z.cascade_id`

// replaceOnce rewrites the first occurrence. Each fragment it rewrites must
// occur exactly once in its default projection; the derivation test proves
// that, so a drifting default projection fails the build's tests rather than
// silently selecting an unmodified projection.
func replaceOnce(sql, old, replacement string) string {
	return strings.Replace(sql, old, replacement, 1)
}

var configurableStatusSnapshotProjectionSQL = func() string {
	sql := replaceOnce(configurableQuorumSnapshotProjectionSQL, configurableRevocationFragment,
		` (r.grant_id IS NOT NULL OR z.grant_id IS NOT NULL),coalesce(r.after_version,z.after_version),
 CASE WHEN z.grant_id IS NOT NULL THEN `+statusRevocationProvenanceSQL(`CASE WHEN a.grant_id IS NULL THEN g.version ELSE g.required_approvals+2 END`)+`
 WHEN r.grant_id IS NULL THEN true ELSE`)
	return replaceOnce(sql, stopsJoinFragment, stopsJoinFragment+statusRevocationJoinSQL)
}()

var directStatusSnapshotProjectionSQL = func() string {
	sql := replaceOnce(directQuorumSnapshotProjectionSQL, directRevocationFragment,
		` (r.grant_id IS NOT NULL OR z.grant_id IS NOT NULL),
 CASE WHEN z.grant_id IS NOT NULL THEN `+statusRevocationProvenanceSQL(`1`)+`
 WHEN r.grant_id IS NULL THEN true ELSE`)
	return replaceOnce(sql, stopsJoinFragment, stopsJoinFragment+statusRevocationJoinSQL)
}()

var configurableStatusSnapshotSQL = configurableStatusSnapshotProjectionSQL + `
 WHERE g.tenant_id=$1 AND g.grant_id=$2
 ORDER BY p.request_version,p.approver_id`

var directStatusSnapshotSQL = directStatusSnapshotProjectionSQL + `
 WHERE g.tenant_id=$1 AND g.grant_id=$2`

var mixedStatusInventorySnapshotSQL = replaceOnce(replaceOnce(mixedGrantInventorySnapshotSQL,
	configurableQuorumSnapshotProjectionSQL, configurableStatusSnapshotProjectionSQL),
	directQuorumSnapshotProjectionSQL, directStatusSnapshotProjectionSQL)

var mixedStatusInventorySQL = mixedGrantInventoryPageSQL + mixedStatusInventorySnapshotSQL
var mixedStatusInventoryByActorSQL = mixedGrantInventoryActorPageSQL + mixedStatusInventorySnapshotSQL
var mixedStatusInventoryByTargetSQL = mixedGrantInventoryTargetPageSQL + mixedStatusInventorySnapshotSQL

type statusTableReader interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}

const statusTablesInstalledSQL = `SELECT pg_catalog.to_regclass('identity_impersonation.status_revocations') IS NOT NULL
 AND pg_catalog.to_regclass('identity.status_cascades') IS NOT NULL`

// statusProjections reports whether readers must use the status-aware
// projections. Status-revoked rows outlive the selection that wrote them, so
// every service reads through them once the history is installed, whether
// or not it selected status revocation itself. A positive observation is
// cached; the history cannot be uninstalled.
func (s *Service) statusProjections(ctx context.Context, q statusTableReader) (bool, error) {
	if s.statusRevocation || s.statusTables != nil && s.statusTables.Load() {
		return true, nil
	}
	var installed bool
	if err := q.QueryRow(ctx, statusTablesInstalledSQL).Scan(&installed); err != nil {
		return false, storageReadError(ctx)
	}
	if installed && s.statusTables != nil {
		s.statusTables.Store(true)
	}
	return installed, nil
}
