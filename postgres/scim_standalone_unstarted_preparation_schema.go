package postgres

import (
	"context"
	"math"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// SCIMStandaloneUnstartedPreparationMigrationSource extends prepared PATCH
// disposition to an exact unstarted managed origin with known provenance. It
// records irreversible refusal in the existing command-ID claim, not the
// original command journal. Existing terminal and legacy rows are unchanged.
type SCIMStandaloneUnstartedPreparationMigrationSource struct {
	Base                       migrations.Source
	Version, ValidationVersion migrations.Version
}

// Load appends forward-only schema and validation after the exact published
// SCIM provenance phases. Install both before selecting unstarted retirement.
func (s SCIMStandaloneUnstartedPreparationMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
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
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if len(history) > migrations.MaxMigrationFiles-2 || !validSCIMPreparationDispositionHistory(history, s.Version) ||
		!validSCIMPreparationProvenanceHistory(history) {
		return nil, invalidRequestKey()
	}
	add, err := migrations.NewMigration(s.Version, "identity_scim_unstarted_preparation_retirement", migrations.TransactionModeDefault, scimUnstartedPreparationRetirementSQL, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	validate, err := migrations.NewMigration(s.ValidationVersion, "identity_scim_unstarted_preparation_retirement_validate", migrations.TransactionModeDefault, scimUnstartedPreparationRetirementValidateSQL, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	return append(append([]migrations.Migration(nil), history...), add, validate), nil
}

func validSCIMPreparationProvenanceHistory(history []migrations.Migration) bool {
	steps := [...]struct {
		name string
		mode migrations.TransactionMode
		sql  string
	}{
		{"identity_scim_standalone_preparation_provenance", migrations.TransactionModeDefault, scimStandalonePreparationProvenanceSQL},
		{"identity_scim_standalone_preparation_provenance_validate", migrations.TransactionModeDefault, scimStandalonePreparationProvenanceValidateSQL},
		{"identity_scim_standalone_preparation_provenance_index", migrations.TransactionModeNone, scimStandalonePreparationProvenanceIndexSQL},
	}
	matched := 0
	var dispositionValidated bool
	for _, migration := range history {
		dispositionValidated = dispositionValidated || migration.Name() == "identity_scim_standalone_preparation_validate"
		for i, expected := range steps {
			if migration.Name() != expected.name {
				continue
			}
			want, err := migrations.NewMigration(migration.Version(), expected.name, expected.mode, expected.sql, "")
			if err != nil || !dispositionValidated || matched != i || migration != want {
				return false
			}
			matched++
		}
	}
	return matched == len(steps)
}

const scimUnstartedPreparationRetirementSQL = `SET LOCAL lock_timeout='5s';
ALTER TABLE identity.identity_command_id_claims
 ADD COLUMN scim_preparation_retired_by bytea,
 ADD CONSTRAINT identity_scim_preparation_retirement_shape CHECK (
  scim_preparation_retired_by IS NULL OR (retired AND octet_length(scim_preparation_retired_by)=16
   AND scim_preparation_retired_by<>command_id)) NOT VALID;

CREATE FUNCTION identity.guard_scim_preparation_retirement() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog AS $guard$
BEGIN
 IF TG_OP='TRUNCATE' THEN
  RAISE EXCEPTION 'permanent command identity' USING ERRCODE='23514';
 END IF;
 IF TG_OP='DELETE' THEN
  IF OLD.scim_preparation_retired_by IS NULL THEN RETURN OLD; END IF;
  RAISE EXCEPTION 'irreversible SCIM preparation retirement' USING ERRCODE='23514';
 END IF;
 IF TG_OP='UPDATE' THEN
  IF OLD.scim_preparation_retired_by IS NULL AND NEW.scim_preparation_retired_by IS NULL THEN RETURN NEW; END IF;
  RAISE EXCEPTION 'irreversible SCIM preparation retirement' USING ERRCODE='23514';
 END IF;
 IF NEW.scim_preparation_retired_by IS NULL THEN RETURN NEW; END IF;
 IF NOT EXISTS (SELECT 1 FROM identity.request_key_mappings m JOIN identity.commands d ON d.tenant_id=m.tenant_id
  WHERE m.command_id=NEW.command_id AND m.scim_preparation_profile IS NOT NULL
  AND m.actor_kind='service-account' AND m.method='PATCH' AND m.route_id='identity.scim.user-patch'
  AND m.request_preparation_erased_by IS NULL AND m.request_preparation_ciphertext IS NOT NULL
  AND d.command_id=NEW.scim_preparation_retired_by AND d.purpose='` + scimStandalonePreparationDispositionOperationID + `' AND d.state='pending') THEN
  RAISE EXCEPTION 'SCIM preparation retirement requires exact custody' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END
$guard$;
CREATE TRIGGER scim_preparation_retirement_immutable BEFORE INSERT OR UPDATE OR DELETE
 ON identity.identity_command_id_claims FOR EACH ROW EXECUTE FUNCTION identity.guard_scim_preparation_retirement();
CREATE TRIGGER scim_preparation_retirement_no_truncate BEFORE TRUNCATE
 ON identity.identity_command_id_claims FOR EACH STATEMENT EXECUTE FUNCTION identity.guard_scim_preparation_retirement();

CREATE FUNCTION identity.require_scim_preparation_retirement_erased() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog AS $guard$
BEGIN
 IF NOT EXISTS (SELECT 1 FROM identity.request_key_mappings WHERE command_id=NEW.command_id
  AND request_preparation_erased_by=NEW.scim_preparation_retired_by AND request_preparation_ciphertext IS NULL) THEN
  RAISE EXCEPTION 'SCIM preparation retirement requires erasure in the same transaction' USING ERRCODE='23514';
 END IF;
 RETURN NULL;
END
$guard$;
CREATE CONSTRAINT TRIGGER scim_preparation_retirement_requires_erasure AFTER INSERT
 ON identity.identity_command_id_claims DEFERRABLE INITIALLY DEFERRED
 FOR EACH ROW WHEN (NEW.scim_preparation_retired_by IS NOT NULL)
 EXECUTE FUNCTION identity.require_scim_preparation_retirement_erased();

CREATE OR REPLACE FUNCTION identity.scim_standalone_preparation_guard() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog AS $guard$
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
    NOT EXISTS (SELECT 1 FROM identity.commands WHERE tenant_id=OLD.tenant_id
       AND purpose='` + scimStandalonePreparationDispositionOperationID + `' AND command_id=NEW.request_preparation_erased_by AND state='pending') THEN
  RAISE EXCEPTION 'immutable request correlation' USING ERRCODE='23514';
 END IF;
 IF NOT EXISTS (SELECT 1 FROM identity.commands WHERE tenant_id=OLD.tenant_id AND purpose=OLD.route_id
       AND command_id=OLD.command_id AND state='committed' AND terminal_class='committed')
    AND (OLD.scim_preparation_profile IS NULL OR NOT EXISTS (
       SELECT 1 FROM identity.identity_command_id_claims WHERE command_id=OLD.command_id AND retired
       AND scim_preparation_retired_by=NEW.request_preparation_erased_by)) THEN
  RAISE EXCEPTION 'request input disposition requires committed or retired custody' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END
$guard$;`

const scimUnstartedPreparationRetirementValidateSQL = `SET LOCAL lock_timeout='5s';
ALTER TABLE identity.identity_command_id_claims VALIDATE CONSTRAINT identity_scim_preparation_retirement_shape;`
