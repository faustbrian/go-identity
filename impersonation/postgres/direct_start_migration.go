package impersonationpostgres

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// DirectStartMigrationSource appends v12 to byte-identical v1-v11 history.
// Apply it before enabling explicitly authorized no-approval Start. Direct
// intent remains in grants with immutable required_approvals=0, requested/v1
// and the actual activation times. It is not an approval or another authority.
// Reviewer-free active/v1 and terminal/v2 rows retain ordinary parent lineage.
// Positive approval profiles retain their v11 storage and transition bounds.
//
// Version twelve is maintenance-only: replacing validated checks scans grants
// and active_grants under exclusive locks until the migration transaction ends.
// The five-second lock timeout bounds acquisition, not scanning or transaction
// duration. The caller owns the maintenance window and bounded transaction.
// Constructors never apply DDL. No rows are rewritten, and there is no
// destructive down migration that could restore stopped or revoked authority.
type DirectStartMigrationSource struct{}

var _ migrations.Source = DirectStartMigrationSource{}

// Load returns fresh forward-only history without I/O. Nil or canceled contexts
// return no partial history through the unchanged predecessor. Resolve migration
// failures before enabling the direct-start writer.
func (DirectStartMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	history, err := (ConfigurableQuorumLifecycleMigrationSource{}).Load(ctx)
	if err != nil {
		return nil, err
	}
	directStart, err := migrations.NewMigration(12, "identity_impersonation_direct_start", migrations.TransactionModeDefault, directStartSchemaSQL, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	return append(history, directStart), nil
}

// grants_check1 is the original exact fifteen-minute request deadline check.
// Only zero-threshold intent uses the actual activation's shorter deadline.
// Existing requester separation, command separation, version ranges, uniqueness,
// approval/request binding and denial/revocation fences remain installed.
const directStartSchemaSQL = `SET LOCAL lock_timeout = '5s';
ALTER TABLE identity_impersonation.grants
 DROP CONSTRAINT grants_required_approvals_check,
 DROP CONSTRAINT grants_quorum_state_check,
 DROP CONSTRAINT grants_check1,
 ADD CONSTRAINT grants_required_approvals_check CHECK(required_approvals BETWEEN 0 AND 32),
 ADD CONSTRAINT grants_direct_state_check CHECK(
  (required_approvals=0 AND state='requested' AND version=1)
  OR (required_approvals BETWEEN 1 AND 32 AND
   ((state='pending_approval' AND version BETWEEN 1 AND required_approvals)
    OR (state='approved' AND version=required_approvals+1)))),
 ADD CONSTRAINT grants_intent_expiry_check CHECK(isfinite(expires_at) AND expires_at<'10000-01-01 00:00:00+00'::timestamptz AND
  ((required_approvals=0 AND expires_at>requested_at AND expires_at<=requested_at+interval '15 minutes')
   OR (required_approvals BETWEEN 1 AND 32 AND expires_at=requested_at+interval '15 minutes')));

ALTER TABLE identity_impersonation.active_grants
 ALTER COLUMN approval_command_id DROP NOT NULL,
 ALTER COLUMN approver_id DROP NOT NULL,
 ALTER COLUMN approver_version DROP NOT NULL,
 ALTER COLUMN approver_authority_version DROP NOT NULL,
 DROP CONSTRAINT active_grants_quorum_state_check,
 ADD CONSTRAINT active_grants_reviewer_state_check CHECK(
  (approval_command_id IS NULL AND approver_id IS NULL AND approver_version IS NULL AND approver_authority_version IS NULL
   AND ((state='active' AND version=1) OR (state IN ('stopped','revoked','expired') AND version=2)))
  OR (approval_command_id IS NOT NULL AND approver_id IS NOT NULL AND approver_version IS NOT NULL AND approver_authority_version IS NOT NULL
   AND ((state='active' AND version BETWEEN 3 AND 34) OR (state IN ('stopped','revoked','expired') AND version BETWEEN 4 AND 35))));

CREATE OR REPLACE FUNCTION identity_impersonation.preserve_activation() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF TG_OP='DELETE' THEN
  RAISE EXCEPTION 'impersonation activation is retained' USING ERRCODE='23514';
 END IF;
 IF (to_jsonb(NEW)-'state'-'version') IS DISTINCT FROM (to_jsonb(OLD)-'state'-'version')
  OR OLD.state<>'active' OR NOT (OLD.version=1 OR OLD.version BETWEEN 3 AND 34)
  OR NEW.state NOT IN ('stopped','revoked','expired') OR NEW.version<>OLD.version+1 THEN
  RAISE EXCEPTION 'impersonation activation lineage is immutable' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END;
$$;

CREATE FUNCTION identity_impersonation.bind_direct_activation() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF NEW.approval_command_id IS NULL THEN
  IF NEW.state<>'active' OR NEW.version<>1 OR NOT EXISTS(
   SELECT 1 FROM identity_impersonation.grants g
   WHERE g.tenant_id=NEW.tenant_id AND g.grant_id=NEW.grant_id
    AND g.required_approvals=0 AND g.state='requested' AND g.version=1
    AND g.requester_id=NEW.actor_id AND g.target_id=NEW.target_id
    AND g.request_digest=NEW.request_digest
    AND g.requested_at=NEW.started_at AND g.expires_at=NEW.expires_at) THEN
   RAISE EXCEPTION 'impersonation direct activation requires its original intent' USING ERRCODE='23514';
  END IF;
 ELSIF EXISTS(SELECT 1 FROM identity_impersonation.grants g
  WHERE g.tenant_id=NEW.tenant_id AND g.grant_id=NEW.grant_id AND g.required_approvals=0) THEN
  RAISE EXCEPTION 'impersonation direct activation has no reviewer' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END;
$$;
CREATE TRIGGER bind_direct_activation BEFORE INSERT ON identity_impersonation.active_grants
 FOR EACH ROW EXECUTE FUNCTION identity_impersonation.bind_direct_activation();

CREATE FUNCTION identity_impersonation.reject_direct_approval() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF EXISTS(SELECT 1 FROM identity_impersonation.grants g
  WHERE g.tenant_id=NEW.tenant_id AND g.grant_id=NEW.grant_id AND g.required_approvals=0) THEN
  RAISE EXCEPTION 'impersonation direct intent cannot receive approval' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END;
$$;
CREATE TRIGGER reject_direct_approval BEFORE INSERT ON identity_impersonation.approvals
 FOR EACH ROW EXECUTE FUNCTION identity_impersonation.reject_direct_approval();

CREATE FUNCTION identity_impersonation.retain_direct_intent() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 RAISE EXCEPTION 'impersonation direct intent is retained' USING ERRCODE='23514';
END;
$$;
CREATE TRIGGER retain_direct_intent BEFORE DELETE ON identity_impersonation.grants
 FOR EACH ROW WHEN (OLD.required_approvals=0) EXECUTE FUNCTION identity_impersonation.retain_direct_intent();
`
