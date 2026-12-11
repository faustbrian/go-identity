package postgres

import (
	"context"
	"math"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// SCIMStandalonePreparationProvenanceMigrationSource extends the existing
// request-key mapping for standalone managed User PATCH. Install all phases
// after its original disposition history and before selecting the writer.
// The mapping keeps the connection tuple, original preparation profile and
// policy revision after ciphertext disposition. Installed legacy mappings
// remain untouched; an absent tuple is unknown, not proof of no retained work.
type SCIMStandalonePreparationProvenanceMigrationSource struct {
	Base                       migrations.Source
	Version, ValidationVersion migrations.Version
	IndexVersion               migrations.Version
}

// Load appends exact, forward-only expansion, validation and concurrent index
// phases. Run the index with a finite caller budget outside a transaction. An
// interrupted build may require removing the exact invalid index before retry.
func (s SCIMStandalonePreparationProvenanceMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || nilStatusSource(s.Base) || s.Version == 0 || s.ValidationVersion <= s.Version ||
		s.IndexVersion <= s.ValidationVersion || s.IndexVersion > migrations.Version(math.MaxInt64) {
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
	if len(history) > migrations.MaxMigrationFiles-3 || !validSCIMPreparationDispositionHistory(history, s.Version) {
		return nil, invalidRequestKey()
	}
	out := append([]migrations.Migration(nil), history...)
	for _, phase := range []struct {
		version migrations.Version
		name    string
		mode    migrations.TransactionMode
		sql     string
	}{
		{s.Version, "identity_scim_standalone_preparation_provenance", migrations.TransactionModeDefault, scimStandalonePreparationProvenanceSQL},
		{s.ValidationVersion, "identity_scim_standalone_preparation_provenance_validate", migrations.TransactionModeDefault, scimStandalonePreparationProvenanceValidateSQL},
		{s.IndexVersion, "identity_scim_standalone_preparation_provenance_index", migrations.TransactionModeNone, scimStandalonePreparationProvenanceIndexSQL},
	} {
		step, err := migrations.NewMigration(phase.version, phase.name, phase.mode, phase.sql, "")
		if err != nil {
			return nil, identity.UnavailableError{}
		}
		out = append(out, step)
	}
	return out, nil
}

func validSCIMPreparationDispositionHistory(history []migrations.Migration, before migrations.Version) bool {
	var last migrations.Version
	var expanded, validated bool
	for _, step := range history {
		if step.Version() <= last || step.Version() >= before {
			return false
		}
		last = step.Version()
		var sql string
		switch step.Name() {
		case "identity_scim_standalone_preparation_disposition":
			if expanded {
				return false
			}
			expanded, sql = true, scimStandalonePreparationDispositionSQL
		case "identity_scim_standalone_preparation_validate":
			if !expanded || validated {
				return false
			}
			validated, sql = true, scimStandalonePreparationValidationSQL
		default:
			continue
		}
		expected, err := migrations.NewMigration(step.Version(), step.Name(), migrations.TransactionModeDefault, sql, "")
		if err != nil || step != expected {
			return false
		}
	}
	return validated
}

const scimStandalonePreparationProvenanceSQL = `SET LOCAL lock_timeout='5s';
ALTER TABLE identity.request_key_mappings
 ADD COLUMN scim_preparation_organization_id identity.directory_id,
 ADD COLUMN scim_preparation_provider_id identity.directory_id,
 ADD COLUMN scim_preparation_connection_id identity.directory_id,
 ADD COLUMN scim_preparation_profile bytea,
 ADD COLUMN scim_preparation_policy_version identity.version,
 ADD CONSTRAINT identity_scim_preparation_provenance_shape CHECK (
  num_nonnulls(scim_preparation_organization_id,scim_preparation_provider_id,scim_preparation_connection_id,
               scim_preparation_profile,scim_preparation_policy_version)=0 OR
  (num_nonnulls(scim_preparation_organization_id,scim_preparation_provider_id,scim_preparation_connection_id,
                scim_preparation_profile,scim_preparation_policy_version)=5
   AND actor_kind='service-account' AND method='PATCH' AND route_id='identity.scim.user-patch'
   AND namespace ~ '^scim-[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]-managed-patch-v1$'
   AND scim_preparation_organization_id ~ '^[A-Za-z0-9_-]{21}[AQgw]$'
   AND scim_preparation_organization_id<>repeat('A',22)
   AND scim_preparation_connection_id ~ '^[A-Za-z0-9_-]{21}[AQgw]$'
   AND scim_preparation_connection_id<>repeat('A',22)
   AND octet_length(scim_preparation_profile)=32 AND scim_preparation_profile<>decode(repeat('00',32),'hex')
   AND request_preparation_identity IS NOT NULL)) NOT VALID;

CREATE FUNCTION identity.keep_scim_preparation_provenance() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog AS $guard$
BEGIN
 IF ROW(NEW.scim_preparation_organization_id,NEW.scim_preparation_provider_id,NEW.scim_preparation_connection_id,
        NEW.scim_preparation_profile,NEW.scim_preparation_policy_version)
    IS DISTINCT FROM ROW(OLD.scim_preparation_organization_id,OLD.scim_preparation_provider_id,OLD.scim_preparation_connection_id,
        OLD.scim_preparation_profile,OLD.scim_preparation_policy_version) THEN
  RAISE EXCEPTION 'immutable SCIM preparation provenance' USING ERRCODE='23514',
   CONSTRAINT='identity_scim_preparation_provenance_immutable';
 END IF;
 RETURN NEW;
END;
$guard$;
CREATE TRIGGER scim_preparation_provenance_immutable BEFORE UPDATE ON identity.request_key_mappings
 FOR EACH ROW EXECUTE FUNCTION identity.keep_scim_preparation_provenance();`

const scimStandalonePreparationProvenanceValidateSQL = `SET LOCAL lock_timeout='5s';
ALTER TABLE identity.request_key_mappings VALIDATE CONSTRAINT identity_scim_preparation_provenance_shape;`

const scimStandalonePreparationProvenanceIndexSQL = `CREATE INDEX CONCURRENTLY identity_scim_preparation_live_scope
 ON identity.request_key_mappings(tenant_id,scim_preparation_organization_id,scim_preparation_provider_id,scim_preparation_connection_id,command_id)
 WHERE scim_preparation_profile IS NOT NULL AND request_preparation_ciphertext IS NOT NULL;`
