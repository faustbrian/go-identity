package impersonationpostgres

// The fixed-one selected projection preserves ordinary admin provenance and
// validates status-origin intent separately against its original Kernel source.
// It supplies the existing safe status/version result, not a fictional revoker
// or administrator reason. Default projections never reference optional tables.
const statusRevocationSnapshotProjectionSQL = `SELECT
 g.requester_id,g.target_id,g.requested_at,g.expires_at AS grant_expires_at,g.state,g.version,
 octet_length(g.request_digest)=32,
 p.command_id,p.approver_id,p.decided_at,
 CASE WHEN p.grant_id IS NULL THEN true ELSE
  p.requester_id=g.requester_id AND p.target_id=g.target_id AND p.request_digest=g.request_digest
 END,
 a.state,a.version,a.started_at,a.expires_at AS child_expires_at,
 CASE WHEN a.grant_id IS NULL THEN true ELSE
  a.actor_id=g.requester_id AND a.target_id=g.target_id AND a.request_digest=g.request_digest
  AND a.approval_command_id=p.command_id AND a.approver_id=p.approver_id
  AND a.activation_command_id ~ '^[A-Za-z0-9_-]{21}[AQgw]$'
  AND a.activation_command_id<>'AAAAAAAAAAAAAAAAAAAAAA'
  AND a.activation_command_id<>g.grant_id AND a.activation_command_id<>p.command_id
 END,
 d.grant_id IS NOT NULL,
 CASE WHEN d.grant_id IS NULL THEN true ELSE
  d.requester_id=g.requester_id AND d.target_id=g.target_id AND d.request_digest=g.request_digest
  AND d.denier_id<>g.requester_id AND d.denier_id<>g.target_id
  AND d.command_id ~ '^[A-Za-z0-9_-]{21}[AQgw]$'
  AND d.command_id<>'AAAAAAAAAAAAAAAAAAAAAA' AND d.command_id<>g.grant_id
  AND d.before_version=1 AND d.after_version=2
  AND d.denied_at>=g.requested_at AND d.denied_at<g.expires_at
 END,
 (r.grant_id IS NOT NULL OR z.grant_id IS NOT NULL),
 CASE WHEN z.grant_id IS NOT NULL THEN
  r.grant_id IS NULL AND g.required_approvals=1
  AND z.requester_id=g.requester_id AND z.target_id=g.target_id AND z.request_digest=g.request_digest
  AND z.before_version=CASE WHEN a.grant_id IS NULL THEN g.version ELSE 3 END
  AND z.after_version=z.before_version+1 AND z.revoked_at>=g.requested_at
  AND (a.grant_id IS NULL OR z.revoked_at>=a.started_at)
  AND c.user_id=z.source_user_id AND c.command_id=z.source_command_id AND c.trigger_event_id=z.source_event_id
  AND c.aggregate_version=z.user_version AND c.authority_version=z.authority_version AND c.requested_at=z.revoked_at
  AND c.generation=1 AND c.operation IN ('identity.user.suspend','identity.admin.user-ban')
  AND c.trigger_event_type='identity.suspended.v1' AND c.trigger_schema_version=1
 ELSE CASE WHEN r.grant_id IS NULL THEN true ELSE
  r.requester_id=g.requester_id AND r.target_id=g.target_id AND r.request_digest=g.request_digest
  AND r.revoker_id<>g.target_id
  AND r.command_id ~ '^[A-Za-z0-9_-]{21}[AQgw]$'
  AND r.command_id<>'AAAAAAAAAAAAAAAAAAAAAA' AND r.command_id<>g.grant_id
  AND r.before_version=CASE WHEN a.grant_id IS NULL THEN g.version ELSE 3 END
  AND r.after_version=r.before_version+1
  AND r.revoked_at>=g.requested_at AND isfinite(r.revoked_at)
  AND r.revoked_at<'10000-01-01 00:00:00+00'::timestamptz
  AND (a.grant_id IS NULL OR r.revoked_at>=a.started_at)
 END END,
 s.grant_id IS NOT NULL,
 CASE WHEN s.grant_id IS NULL THEN true ELSE
  s.actor_id=g.requester_id AND s.target_id=g.target_id
  AND s.activation_command_id=a.activation_command_id
  AND s.command_id ~ '^[A-Za-z0-9_-]{21}[AQgw]$'
  AND s.command_id<>'AAAAAAAAAAAAAAAAAAAAAA'
  AND s.command_id<>g.grant_id AND s.command_id<>a.activation_command_id AND s.command_id<>p.command_id
  AND s.stopped_at>=a.started_at AND s.stopped_at<a.expires_at
 END,
 d.after_version,coalesce(r.after_version,z.after_version)
 FROM identity_impersonation.grants g
 LEFT JOIN identity_impersonation.approvals p ON p.tenant_id=g.tenant_id AND p.grant_id=g.grant_id AND p.request_version=1
 LEFT JOIN identity_impersonation.active_grants a ON a.tenant_id=g.tenant_id AND a.grant_id=g.grant_id
 LEFT JOIN identity_impersonation.denials d ON d.tenant_id=g.tenant_id AND d.grant_id=g.grant_id
 LEFT JOIN identity_impersonation.revocations r ON r.tenant_id=g.tenant_id AND r.grant_id=g.grant_id
 LEFT JOIN identity_impersonation.stops s ON s.tenant_id=g.tenant_id AND s.grant_id=g.grant_id
 LEFT JOIN identity_impersonation.status_revocations z ON z.tenant_id=g.tenant_id AND z.grant_id=g.grant_id
 LEFT JOIN identity.status_cascades c ON c.tenant_id=z.tenant_id AND c.cascade_id=z.cascade_id`

const statusRevocationSnapshotSQL = statusRevocationSnapshotProjectionSQL + `
 WHERE g.tenant_id=$1 AND g.grant_id=$2`

const statusRevocationInventorySQL = grantInventoryPageSQL + fixedGrantInventorySnapshotSQL + statusRevocationSnapshotProjectionSQL + grantInventoryProbeSQL + grantInventoryOrderSQL
const statusRevocationInventoryByActorSQL = grantInventoryActorPageSQL + fixedGrantInventorySnapshotSQL + statusRevocationSnapshotProjectionSQL + grantInventoryProbeSQL + grantInventoryOrderSQL
const statusRevocationInventoryByTargetSQL = grantInventoryTargetPageSQL + fixedGrantInventorySnapshotSQL + statusRevocationSnapshotProjectionSQL + grantInventoryProbeSQL + grantInventoryOrderSQL
