package impersonationpostgres

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// ReasonRetentionMigrationSource appends v13 to unchanged v1–v12 history.
// Install the complete history and identity/postgres StatusMigrationSource
// before enabling reason retention. Load never executes DDL or erases data.
//
// This maintenance-only migration replaces payload checks under exclusive
// table locks, validating existing rows. The caller owns a bounded migration
// transaction and maintenance window; lock_timeout bounds acquisition only.
// Code rollback retains erasure records and cannot restore deleted custody.
// Older reason-bearing readers fail closed after erasure; safe metadata and
// receipt-only recovery remain available. No destructive downgrade is provided.
type ReasonRetentionMigrationSource struct{}

var _ migrations.Source = ReasonRetentionMigrationSource{}

// Load returns a fresh forward-only history and preserves predecessor context
// validation and cancellation. Erasure is a separate explicit operator call.
func (ReasonRetentionMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	history, err := (DirectStartMigrationSource{}).Load(ctx)
	if err != nil {
		return nil, err
	}
	next, err := migrations.NewMigration(13, "identity_impersonation_reason_retention", migrations.TransactionModeDefault, reasonRetentionSchemaSQL, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	return append(history, next), nil
}

const reasonRetentionSchemaSQL = `SET LOCAL lock_timeout = '5s';
CREATE TABLE identity_impersonation.reason_erasures (
 tenant_id identity_impersonation.directory_id NOT NULL,
 grant_id text COLLATE "C" NOT NULL,
 requester_id identity_impersonation.directory_id NOT NULL,
 target_id identity_impersonation.directory_id NOT NULL,
 request_digest bytea NOT NULL CHECK(octet_length(request_digest)=32),
 scope text[] NOT NULL CHECK(cardinality(scope) BETWEEN 1 AND 64 AND array_position(scope,NULL) IS NULL),
 policy_id identity_impersonation.directory_id NOT NULL,
 policy_version numeric(20,0) NOT NULL CHECK(policy_version BETWEEN 1 AND 18446744073709551615),
 required_approvals smallint NOT NULL CHECK(required_approvals BETWEEN 0 AND 32),
 retention_policy_version numeric(20,0) NOT NULL CHECK(retention_policy_version BETWEEN 1 AND 18446744073709551615),
 retention_period_us bigint NOT NULL CHECK(retention_period_us BETWEEN 1 AND 9223372036854775),
 latest_source_at timestamptz NOT NULL CHECK(isfinite(latest_source_at)),
 erased_at timestamptz NOT NULL CHECK(isfinite(erased_at) AND erased_at>=latest_source_at+retention_period_us*interval '1 microsecond'),
 PRIMARY KEY(tenant_id,grant_id),
 FOREIGN KEY(tenant_id,grant_id,requester_id,target_id,request_digest)
  REFERENCES identity_impersonation.grants(tenant_id,grant_id,requester_id,target_id,request_digest)
);
CREATE TRIGGER preserve_reason_erasure BEFORE UPDATE OR DELETE ON identity_impersonation.reason_erasures
 FOR EACH ROW EXECUTE FUNCTION identity_impersonation.preserve_stop();

ALTER TABLE identity_impersonation.grants DROP CONSTRAINT grants_encrypted_payload_check,
 ADD CONSTRAINT grants_encrypted_payload_check CHECK(octet_length(encrypted_payload) BETWEEN 0 AND 65536);
ALTER TABLE identity_impersonation.approvals DROP CONSTRAINT approvals_encrypted_payload_check,
 ADD CONSTRAINT approvals_encrypted_payload_check CHECK(octet_length(encrypted_payload) BETWEEN 0 AND 65536);
ALTER TABLE identity_impersonation.denials DROP CONSTRAINT denials_encrypted_payload_check,
 ADD CONSTRAINT denials_encrypted_payload_check CHECK(octet_length(encrypted_payload) BETWEEN 0 AND 65536);
ALTER TABLE identity_impersonation.revocations DROP CONSTRAINT revocations_encrypted_payload_check,
 ADD CONSTRAINT revocations_encrypted_payload_check CHECK(octet_length(encrypted_payload) BETWEEN 0 AND 65536);

CREATE FUNCTION identity_impersonation.is_reason_erasure(tenant text,grant_key text,old_row jsonb,new_row jsonb) RETURNS boolean LANGUAGE sql STABLE AS $$
 SELECT (old_row-'encrypted_payload')=(new_row-'encrypted_payload')
  AND new_row->>'encrypted_payload'='\x'
  AND old_row->>'encrypted_payload'<>'\x'
  AND EXISTS(SELECT 1 FROM identity_impersonation.reason_erasures WHERE tenant_id=tenant AND grant_id=grant_key);
$$;

CREATE OR REPLACE FUNCTION identity_impersonation.preserve_request() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF identity_impersonation.is_reason_erasure(OLD.tenant_id,OLD.grant_id,to_jsonb(OLD),to_jsonb(NEW)) THEN
  RETURN NEW;
 END IF;
 IF octet_length(OLD.encrypted_payload)=0 OR
  ROW(NEW.tenant_id,NEW.grant_id,NEW.requester_id,NEW.target_id,NEW.request_digest,NEW.encrypted_payload,NEW.requested_at,NEW.expires_at,NEW.required_approvals)
  IS DISTINCT FROM ROW(OLD.tenant_id,OLD.grant_id,OLD.requester_id,OLD.target_id,OLD.request_digest,OLD.encrypted_payload,OLD.requested_at,OLD.expires_at,OLD.required_approvals)
  OR OLD.state<>'pending_approval' OR OLD.version NOT BETWEEN 1 AND OLD.required_approvals
  OR NEW.version<>OLD.version+1
  OR NOT ((NEW.state='pending_approval' AND NEW.version BETWEEN 1 AND NEW.required_approvals)
   OR (NEW.state='approved' AND NEW.version=NEW.required_approvals+1)) THEN
  RAISE EXCEPTION 'impersonation request is immutable' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END;
$$;

CREATE FUNCTION identity_impersonation.preserve_reason_record() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF TG_OP='UPDATE' AND identity_impersonation.is_reason_erasure(OLD.tenant_id,OLD.grant_id,to_jsonb(OLD),to_jsonb(NEW)) THEN
  RETURN NEW;
 END IF;
 RAISE EXCEPTION 'impersonation decision is immutable' USING ERRCODE='23514';
END;
$$;
DROP TRIGGER preserve_approval ON identity_impersonation.approvals;
CREATE TRIGGER preserve_approval BEFORE UPDATE OR DELETE ON identity_impersonation.approvals
 FOR EACH ROW EXECUTE FUNCTION identity_impersonation.preserve_reason_record();
DROP TRIGGER preserve_denial ON identity_impersonation.denials;
CREATE TRIGGER preserve_denial BEFORE UPDATE OR DELETE ON identity_impersonation.denials
 FOR EACH ROW EXECUTE FUNCTION identity_impersonation.preserve_reason_record();
DROP TRIGGER preserve_revocation ON identity_impersonation.revocations;
CREATE TRIGGER preserve_revocation BEFORE UPDATE OR DELETE ON identity_impersonation.revocations
 FOR EACH ROW EXECUTE FUNCTION identity_impersonation.preserve_reason_record();

CREATE FUNCTION identity_impersonation.reject_empty_reason_insert() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF octet_length(NEW.encrypted_payload)=0 OR EXISTS(
  SELECT 1 FROM identity_impersonation.reason_erasures WHERE tenant_id=NEW.tenant_id AND grant_id=NEW.grant_id) THEN
  RAISE EXCEPTION 'impersonation reason custody is erased' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END;
$$;
CREATE TRIGGER require_request_reason BEFORE INSERT ON identity_impersonation.grants
 FOR EACH ROW EXECUTE FUNCTION identity_impersonation.reject_empty_reason_insert();
CREATE TRIGGER require_approval_reason BEFORE INSERT ON identity_impersonation.approvals
 FOR EACH ROW EXECUTE FUNCTION identity_impersonation.reject_empty_reason_insert();
CREATE TRIGGER require_denial_reason BEFORE INSERT ON identity_impersonation.denials
 FOR EACH ROW EXECUTE FUNCTION identity_impersonation.reject_empty_reason_insert();
CREATE TRIGGER require_revocation_reason BEFORE INSERT ON identity_impersonation.revocations
 FOR EACH ROW EXECUTE FUNCTION identity_impersonation.reject_empty_reason_insert();

DROP TRIGGER reject_revoked_approval ON identity_impersonation.grants;
CREATE TRIGGER reject_revoked_approval BEFORE UPDATE OF state,version ON identity_impersonation.grants
 FOR EACH ROW EXECUTE FUNCTION identity_impersonation.reject_revoked_approval();
`
