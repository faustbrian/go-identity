package impersonationpostgres

import (
	"context"
	"math"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/impersonation"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// UserAnonymizeReasonMigrationSource adds identity/impersonation's user
// anonymization progress and reason-erasure records. It runs in its own
// namespace at a composition-allocated Version, after the complete
// ReasonRetentionMigrationSource (v1-v13) history and the identity/postgres
// user anonymization schema. Its SQL refuses to run on any narrower
// impersonation prefix, so it cannot install against another profile's chain.
// It only creates storage and widens the reason-erasure predicate; it erases
// nothing. There is no down migration.
type UserAnonymizeReasonMigrationSource struct {
	Version migrations.Version
}

var _ migrations.Source = UserAnonymizeReasonMigrationSource{}

// Load returns the single forward migration without I/O.
func (s UserAnonymizeReasonMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || s.Version == 0 || s.Version > migrations.Version(math.MaxInt64) {
		return nil, impersonation.ErrInvalidInput
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	migration, err := migrations.NewMigration(s.Version, "identity_impersonation_user_anonymize_reasons", migrations.TransactionModeDefault, userAnonymizeReasonSchemaSQL, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	return []migrations.Migration{migration}, nil
}

const userAnonymizeReasonSchemaSQL = `SET LOCAL lock_timeout='5s';
DO $require$
BEGIN
 IF to_regclass('identity_impersonation.reason_erasures') IS NULL
  OR to_regclass('identity_impersonation.denials') IS NULL
  OR to_regclass('identity_impersonation.approvals') IS NULL
  OR to_regclass('identity_impersonation.active_grants') IS NULL
  OR to_regclass('identity_impersonation.revocations') IS NULL
  OR to_regclass('identity_impersonation.stops') IS NULL
  OR to_regprocedure('identity_impersonation.is_reason_erasure(text,text,jsonb,jsonb)') IS NULL
  OR to_regprocedure('identity_impersonation.reject_empty_reason_insert()') IS NULL
  OR to_regclass('identity.user_anonymize_consumers') IS NULL THEN
  RAISE EXCEPTION 'impersonation reason anonymization requires the v1-v13 reason-retention chain and user anonymization schema' USING ERRCODE='55000';
 END IF;
END;
$require$;
CREATE TABLE identity_impersonation.user_anonymize_reasons (
 tenant_id identity.directory_id NOT NULL,
 subject_id identity.directory_id NOT NULL,
 cascade_id text COLLATE "C" NOT NULL,
 generation identity.version NOT NULL,
 consumer_id text COLLATE "C" NOT NULL DEFAULT 'identity/impersonation' CHECK(consumer_id='identity/impersonation'),
 manifest_version text COLLATE "C" NOT NULL CHECK(manifest_version='identity-lifecycle-consumers-v1'),
 command_id identity.directory_id NOT NULL,
 privacy_epoch identity.version NOT NULL,
 participant boolean NOT NULL DEFAULT false,
 state text COLLATE "C" NOT NULL CHECK(state IN ('pending','applied','not-applicable')),
 occurred_at timestamptz CHECK(isfinite(occurred_at)),
 key_version bigint CHECK(key_version BETWEEN 1 AND 4294967295),
 acknowledgement bytea CHECK(octet_length(acknowledgement) BETWEEN 1 AND 1024),
 PRIMARY KEY(tenant_id,cascade_id,generation),
 UNIQUE(tenant_id,subject_id,privacy_epoch),
 FOREIGN KEY(tenant_id,subject_id) REFERENCES identity.users(tenant_id,user_id),
 FOREIGN KEY(tenant_id,cascade_id,generation,consumer_id) REFERENCES identity.user_anonymize_consumers(tenant_id,cascade_id,generation,consumer_id),
 CHECK((state='pending' AND occurred_at IS NULL AND key_version IS NULL AND acknowledgement IS NULL) OR
 (state IN ('applied','not-applicable') AND occurred_at IS NOT NULL AND key_version IS NOT NULL AND acknowledgement IS NOT NULL)),
 CHECK(state<>'not-applicable' OR NOT participant),
 CHECK(state<>'applied' OR participant)
);
CREATE FUNCTION identity_impersonation.keep_user_anonymize_reason() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog AS $guard$
BEGIN
 IF TG_OP='DELETE' OR OLD.acknowledgement IS NOT NULL THEN
  RAISE EXCEPTION 'impersonation anonymization checkpoint is immutable' USING ERRCODE='23514';
 END IF;
 IF (OLD.participant AND NOT NEW.participant) OR
    (to_jsonb(NEW)-ARRAY['participant','state','occurred_at','key_version','acknowledgement']) IS DISTINCT FROM
    (to_jsonb(OLD)-ARRAY['participant','state','occurred_at','key_version','acknowledgement']) THEN
  RAISE EXCEPTION 'impersonation anonymization binding is immutable' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END;
$guard$;
CREATE TRIGGER user_anonymize_reason_guard BEFORE UPDATE OR DELETE
 ON identity_impersonation.user_anonymize_reasons FOR EACH ROW
 EXECUTE FUNCTION identity_impersonation.keep_user_anonymize_reason();
CREATE TABLE identity_impersonation.reason_anonymizations (
 tenant_id identity_impersonation.directory_id NOT NULL,
 grant_id text COLLATE "C" NOT NULL,
 subject_id identity.directory_id NOT NULL,
 cascade_id text COLLATE "C" NOT NULL,
 generation identity.version NOT NULL,
 erased_at timestamptz NOT NULL CHECK(isfinite(erased_at)),
 PRIMARY KEY(tenant_id,grant_id),
 FOREIGN KEY(tenant_id,grant_id) REFERENCES identity_impersonation.grants(tenant_id,grant_id),
 FOREIGN KEY(tenant_id,cascade_id,generation) REFERENCES identity_impersonation.user_anonymize_reasons(tenant_id,cascade_id,generation)
);
CREATE TRIGGER preserve_reason_anonymization BEFORE UPDATE OR DELETE ON identity_impersonation.reason_anonymizations
 FOR EACH ROW EXECUTE FUNCTION identity_impersonation.preserve_stop();
CREATE OR REPLACE FUNCTION identity_impersonation.is_reason_erasure(tenant text,grant_key text,old_row jsonb,new_row jsonb) RETURNS boolean LANGUAGE sql STABLE AS $$
 SELECT (old_row-'encrypted_payload')=(new_row-'encrypted_payload')
  AND new_row->>'encrypted_payload'='\x'
  AND old_row->>'encrypted_payload'<>'\x'
  AND (EXISTS(SELECT 1 FROM identity_impersonation.reason_erasures WHERE tenant_id=tenant AND grant_id=grant_key)
   OR EXISTS(SELECT 1 FROM identity_impersonation.reason_anonymizations WHERE tenant_id=tenant AND grant_id=grant_key));
$$;
CREATE OR REPLACE FUNCTION identity_impersonation.reject_empty_reason_insert() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF octet_length(NEW.encrypted_payload)=0
  OR EXISTS(SELECT 1 FROM identity_impersonation.reason_erasures WHERE tenant_id=NEW.tenant_id AND grant_id=NEW.grant_id)
  OR EXISTS(SELECT 1 FROM identity_impersonation.reason_anonymizations WHERE tenant_id=NEW.tenant_id AND grant_id=NEW.grant_id) THEN
  RAISE EXCEPTION 'impersonation reason custody is erased' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END;
$$;`
