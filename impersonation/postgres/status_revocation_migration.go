package impersonationpostgres

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// StatusRevocationMigrationSource appends14–19 after unchanged native1–13.
// Install the public Kernel status and impersonation checkpoint histories
// first, then all native suffix steps before selecting the runtime. Each
// existing-table trigger takes a separately bounded metadata lock. No old row
// or administrator provenance is rewritten. Rollback retains terminal intent.
type StatusRevocationMigrationSource struct{}

func (StatusRevocationMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil {
		return nil, identity.InvalidInputError{Field: "impersonation_status_revocation_migration"}
	}
	history, err := (ReasonRetentionMigrationSource{}).Load(ctx)
	if err != nil {
		return nil, err
	}
	for _, next := range []struct {
		version   migrations.Version
		name, sql string
	}{
		{14, "impersonation_status_revocation_intent", statusRevocationSchemaSQL},
		{15, "impersonation_status_approval_fence", statusRevocationApprovalFenceSQL},
		{16, "impersonation_status_activation_fence", statusRevocationActivationFenceSQL},
		{17, "impersonation_status_admin_revocation_fence", statusRevocationAdminFenceSQL},
		{18, "impersonation_status_denial_fence", statusRevocationDenialFenceSQL},
		{19, "impersonation_status_stop_fence", statusRevocationStopFenceSQL},
		{20, "impersonation_status_profile_versions", statusRevocationProfileVersionsSQL},
		{21, "impersonation_status_profile_versions_validate", statusRevocationProfileVersionsValidateSQL},
		{22, "impersonation_status_fixed_one_versions_drop", statusRevocationFixedOneVersionsDropSQL},
	} {
		step, err := migrations.NewMigration(next.version, next.name, migrations.TransactionModeDefault, next.sql, "")
		if err != nil {
			return nil, identity.UnavailableError{}
		}
		history = append(history, step)
	}
	return history, nil
}

const statusRevocationSchemaSQL = `SET LOCAL lock_timeout='5s';
CREATE TABLE identity_impersonation.status_revocations (
 tenant_id identity_impersonation.directory_id NOT NULL,
 grant_id text COLLATE "C" NOT NULL,
 requester_id identity_impersonation.directory_id NOT NULL,
 target_id identity_impersonation.directory_id NOT NULL CHECK(target_id<>requester_id),
 request_digest bytea NOT NULL CHECK(octet_length(request_digest)=32),
 before_version smallint NOT NULL CHECK(before_version BETWEEN 1 AND 3),
 after_version smallint NOT NULL CHECK(after_version=before_version+1),
 cascade_id text COLLATE "C" NOT NULL,
 consumer_id text COLLATE "C" NOT NULL CHECK(consumer_id='identity/impersonation'),
 source_user_id identity_impersonation.directory_id NOT NULL CHECK(source_user_id IN (requester_id,target_id)),
 source_command_id text COLLATE "C" NOT NULL CHECK(source_command_id ~ '^[A-Za-z0-9_-]{21}[AQgw]$' AND source_command_id<>'AAAAAAAAAAAAAAAAAAAAAA'),
 source_event_id text COLLATE "C" NOT NULL CHECK(octet_length(source_event_id) BETWEEN 1 AND 256),
 user_version numeric(20,0) NOT NULL CHECK(user_version BETWEEN 2 AND 18446744073709551615),
 authority_version numeric(20,0) NOT NULL CHECK(authority_version BETWEEN 2 AND 18446744073709551615),
 revoked_at timestamptz NOT NULL CHECK(isfinite(revoked_at)),
 PRIMARY KEY(tenant_id,grant_id),
 FOREIGN KEY(tenant_id,grant_id,requester_id,target_id,request_digest)
  REFERENCES identity_impersonation.grants(tenant_id,grant_id,requester_id,target_id,request_digest),
 FOREIGN KEY(tenant_id,cascade_id,consumer_id)
  REFERENCES identity.status_consumers(tenant_id,cascade_id,consumer_id)
);
CREATE INDEX status_revocations_by_source ON identity_impersonation.status_revocations(tenant_id,source_command_id,source_user_id);
CREATE TRIGGER preserve_status_revocation BEFORE UPDATE OR DELETE ON identity_impersonation.status_revocations
 FOR EACH ROW EXECUTE FUNCTION identity_impersonation.preserve_stop();
CREATE FUNCTION identity_impersonation.reject_status_revoked_grant() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF EXISTS(SELECT 1 FROM identity_impersonation.status_revocations WHERE tenant_id=NEW.tenant_id AND grant_id=NEW.grant_id) THEN
  RAISE EXCEPTION 'impersonation grant is status-revoked' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END;
$$;`

const statusRevocationApprovalFenceSQL = `SET LOCAL lock_timeout='5s';
CREATE TRIGGER reject_status_revoked_approval BEFORE UPDATE OF state,version ON identity_impersonation.grants
 FOR EACH ROW EXECUTE FUNCTION identity_impersonation.reject_status_revoked_grant();`
const statusRevocationActivationFenceSQL = `SET LOCAL lock_timeout='5s';
CREATE TRIGGER reject_status_revoked_activation BEFORE INSERT ON identity_impersonation.active_grants
 FOR EACH ROW EXECUTE FUNCTION identity_impersonation.reject_status_revoked_grant();`
const statusRevocationAdminFenceSQL = `SET LOCAL lock_timeout='5s';
CREATE TRIGGER reject_status_revoked_admin_revocation BEFORE INSERT ON identity_impersonation.revocations
 FOR EACH ROW EXECUTE FUNCTION identity_impersonation.reject_status_revoked_grant();`
const statusRevocationDenialFenceSQL = `SET LOCAL lock_timeout='5s';
CREATE TRIGGER reject_status_revoked_denial BEFORE INSERT ON identity_impersonation.denials
 FOR EACH ROW EXECUTE FUNCTION identity_impersonation.reject_status_revoked_grant();`
const statusRevocationStopFenceSQL = `SET LOCAL lock_timeout='5s';
CREATE TRIGGER reject_status_revoked_stop BEFORE INSERT ON identity_impersonation.stops
 FOR EACH ROW EXECUTE FUNCTION identity_impersonation.reject_status_revoked_grant();`

// Quorum and direct-start grants reach versions past fixed-one's 1..3: a
// pending quorum grant up to 32, an approved one up to 33 and its activation
// up to 34. Each step is its own transaction so no step holds ACCESS
// EXCLUSIVE while it scans: the widened check is added NOT VALID, validated
// under SHARE UPDATE EXCLUSIVE, and only then the fixed-one check dropped.
const statusRevocationProfileVersionsSQL = `SET LOCAL lock_timeout='5s';
ALTER TABLE identity_impersonation.status_revocations
 ADD CONSTRAINT status_revocations_profile_before_version_check CHECK(before_version BETWEEN 1 AND 34) NOT VALID;`
const statusRevocationProfileVersionsValidateSQL = `SET LOCAL lock_timeout='5s';
ALTER TABLE identity_impersonation.status_revocations VALIDATE CONSTRAINT status_revocations_profile_before_version_check;`
const statusRevocationFixedOneVersionsDropSQL = `SET LOCAL lock_timeout='5s';
ALTER TABLE identity_impersonation.status_revocations DROP CONSTRAINT status_revocations_before_version_check;`
