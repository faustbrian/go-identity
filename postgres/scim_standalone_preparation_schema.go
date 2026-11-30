package postgres

import (
	"context"
	"math"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// SCIMStandalonePreparationDispositionMigrationSource permits one irreversible
// ciphertext removal for a committed standalone managed SCIM User PATCH. It
// retains the preparation identity, request correlation, and the disposition
// command ID. Install both steps before enabling the operator. No stored row is
// rewritten by the migration; no down migration can recover erased ciphertext.
type SCIMStandalonePreparationDispositionMigrationSource struct {
	Base              migrations.Source
	Version           migrations.Version
	ValidationVersion migrations.Version
}

// Load appends bounded-lock schema installation and separate constraint validation
// to the unchanged request-key preparation history.
func (s SCIMStandalonePreparationDispositionMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || nilStatusSource(s.Base) || s.Version == 0 || s.ValidationVersion <= s.Version || s.ValidationVersion > migrations.Version(math.MaxInt64) {
		return nil, invalidRequestKey()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	history, err := s.Base.Load(ctx)
	if err != nil {
		return nil, err
	}
	prepared := false
	for _, migration := range history {
		if migration.Version() >= s.Version {
			return nil, invalidRequestKey()
		}
		prepared = prepared || migration.Name() == "identity_request_key_preparation"
	}
	if !prepared {
		return nil, invalidRequestKey()
	}
	schema, err := migrations.NewMigration(s.Version, "identity_scim_standalone_preparation_disposition", migrations.TransactionModeDefault, scimStandalonePreparationDispositionSQL, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	validation, err := migrations.NewMigration(s.ValidationVersion, "identity_scim_standalone_preparation_validate", migrations.TransactionModeDefault, scimStandalonePreparationValidationSQL, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	return append(append([]migrations.Migration(nil), history...), schema, validation), nil
}

const scimStandalonePreparationDispositionOperationID = "identity.scim.connection-delete.dispose-standalone-preparation"

const scimStandalonePreparationDispositionSQL = `SET LOCAL lock_timeout = '5s';
ALTER TABLE identity.request_key_mappings
 ADD COLUMN request_preparation_erased_by bytea,
 DROP CONSTRAINT identity_request_preparation_shape,
 ADD CONSTRAINT identity_request_preparation_disposition_shape CHECK (
  (request_preparation_erased_by IS NULL AND (
   num_nonnulls(request_preparation_identity,request_preparation_ciphertext)=0 OR
   (request_preparation_identity IS NOT NULL AND octet_length(request_preparation_identity)=32 AND
    request_preparation_ciphertext IS NOT NULL AND octet_length(request_preparation_ciphertext) BETWEEN 1 AND 1048576))) OR
  (request_preparation_erased_by IS NOT NULL AND octet_length(request_preparation_erased_by)=16 AND
   request_preparation_erased_by<>command_id AND request_preparation_identity IS NOT NULL AND
   octet_length(request_preparation_identity)=32 AND request_preparation_ciphertext IS NULL)) NOT VALID;

CREATE FUNCTION identity.scim_standalone_preparation_guard() RETURNS trigger LANGUAGE plpgsql AS $fn$
BEGIN
 IF TG_OP='INSERT' THEN
  IF NEW.request_preparation_erased_by IS NULL THEN RETURN NEW; END IF;
  RAISE EXCEPTION 'immutable request correlation' USING ERRCODE='23514';
 END IF;
 IF OLD.request_preparation_erased_by IS NOT NULL OR OLD.request_preparation_ciphertext IS NULL OR
    NEW.request_preparation_erased_by IS NULL OR NEW.request_preparation_ciphertext IS NOT NULL OR
    OLD.actor_kind<>'service-account' OR OLD.method<>'PATCH' OR OLD.route_id<>'identity.scim.user-patch' OR
    OLD.namespace !~ '^scim-[A-Za-z0-9_-]{43}-managed-patch-v1$' OR
    ROW(NEW.namespace,NEW.tenant_id,NEW.actor_id,NEW.actor_kind,NEW.method,NEW.route_id,NEW.key_digest,
        NEW.command_id,NEW.fingerprint,NEW.fingerprint_key_version,NEW.safe_fields,NEW.created_at,NEW.request_preparation_identity)
       IS DISTINCT FROM
    ROW(OLD.namespace,OLD.tenant_id,OLD.actor_id,OLD.actor_kind,OLD.method,OLD.route_id,OLD.key_digest,
        OLD.command_id,OLD.fingerprint,OLD.fingerprint_key_version,OLD.safe_fields,OLD.created_at,OLD.request_preparation_identity) OR
    NOT EXISTS (SELECT 1 FROM identity.commands WHERE tenant_id=OLD.tenant_id AND purpose=OLD.route_id
       AND command_id=OLD.command_id AND state='committed' AND terminal_class='committed') OR
    NOT EXISTS (SELECT 1 FROM identity.commands WHERE tenant_id=OLD.tenant_id
       AND purpose='` + scimStandalonePreparationDispositionOperationID + `' AND command_id=NEW.request_preparation_erased_by AND state='pending') THEN
  RAISE EXCEPTION 'immutable request correlation' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END
$fn$;
DROP TRIGGER request_key_mapping_immutable ON identity.request_key_mappings;
CREATE TRIGGER request_key_mapping_immutable BEFORE DELETE OR TRUNCATE
 ON identity.request_key_mappings FOR EACH STATEMENT EXECUTE FUNCTION identity.request_key_immutable();
CREATE TRIGGER request_key_mapping_preparation_guard BEFORE INSERT OR UPDATE
 ON identity.request_key_mappings FOR EACH ROW EXECUTE FUNCTION identity.scim_standalone_preparation_guard();`

const scimStandalonePreparationValidationSQL = `SET LOCAL lock_timeout = '5s';
ALTER TABLE identity.request_key_mappings VALIDATE CONSTRAINT identity_request_preparation_disposition_shape;`
