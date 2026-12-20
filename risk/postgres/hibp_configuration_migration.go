package postgres

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"math"
	"strconv"
	"strings"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/jackc/pgx/v5"
)

// HIBPConfigurationMigrationSource extends the existing profile/effect owner
// without renaming tables or rewriting historical resets. Version reserves four
// permanent consecutive migrations: bounded metadata, then separate profile,
// ownership-FK and effect-kind validations. Install before selecting new code.
// No existing migration/checksum, command bytes or original reset SQL changes.
type HIBPConfigurationMigrationSource struct {
	Schema  string
	Version migrations.Version
}

func (s HIBPConfigurationMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || !validSchema(s.Schema) || s.Version == 0 || s.Version > migrations.Version(math.MaxInt64-3) {
		return nil, identity.InvalidInputError{Field: "hibp_configuration_schema"}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	schema := pgx.Identifier{s.Schema}.Sanitize()
	statements := []struct{ name, sql string }{
		{"identity_risk_hibp_configuration_schema", strings.ReplaceAll(hibpConfigurationSchemaSQL, "@schema@", schema)},
		{"identity_risk_hibp_configuration_profile_validated", `SET LOCAL lock_timeout='2s'; ALTER TABLE ` + schema + `.hibp_cache_profiles VALIDATE CONSTRAINT hibp_configured_profile;`},
		{"identity_risk_hibp_configuration_owner_validated", `SET LOCAL lock_timeout='2s'; ALTER TABLE ` + schema + `.hibp_cache_resets VALIDATE CONSTRAINT hibp_profile_effect_owner_ref;`},
		{"identity_risk_hibp_configuration_effect_validated", `SET LOCAL lock_timeout='2s'; ALTER TABLE ` + schema + `.hibp_cache_resets VALIDATE CONSTRAINT hibp_cache_effect_kind;`},
	}
	result := make([]migrations.Migration, 0, len(statements))
	for i, statement := range statements {
		m, err := migrations.NewMigration(s.Version+migrations.Version(i), statement.name, migrations.TransactionModeDefault, statement.sql, "")
		if err != nil {
			return nil, identity.UnavailableError{}
		}
		result = append(result, m)
	}
	return result, nil
}

// HIBPConfigurationEnrollmentSource is an explicit single-profile installation
// step, not runtime bootstrap or a data backfill. It binds the actual existing
// concrete Client at its exact expected native revision and initial generation.
// It retains revision, command/event identity and all original reset evidence.
// Choose a separate permanent migration version after schema/validations.
type HIBPConfigurationEnrollmentSource struct {
	Config           HIBPConfigurationChangeConfig
	ExpectedRevision uint64
	Version          migrations.Version
}

func (s HIBPConfigurationEnrollmentSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	a, err := NewHIBPConfigurationChangeAuthority(s.Config)
	if ctx == nil || err != nil || s.Config.ConfigurationGeneration != 1 || s.ExpectedRevision == 0 || s.Version == 0 || s.Version > migrations.Version(math.MaxInt64) {
		return nil, identity.InvalidInputError{Field: "hibp_configuration_enrollment"}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	text := func(v string) string {
		return "convert_from(decode('" + hex.EncodeToString([]byte(v)) + "','hex'),'UTF8')"
	}
	id, _ := base64.RawURLEncoding.DecodeString(string(a.config.Profile.ProfileID))
	digest := a.config.Current.Digest()
	sql := `SET LOCAL lock_timeout='2s'; DO $$ BEGIN
UPDATE ` + a.profile.schema + `.hibp_cache_profiles SET settings_digest=decode('` + hex.EncodeToString(digest[:]) + `','hex')
WHERE tenant_id=` + text(string(a.config.Profile.TenantID)) + ` AND profile_id=decode('` + hex.EncodeToString(id) + `','hex')
AND configuration_version=` + text(a.config.Current.Version()) + ` AND policy_id=` + text(a.config.Profile.PolicyID) + `
AND policy_version=` + strconv.FormatUint(a.config.Profile.PolicyVersion, 10) + ` AND authority_namespace=` + text(a.config.Profile.AuthorityNamespace) + `
AND revision=` + strconv.FormatUint(s.ExpectedRevision, 10) + ` AND configuration_generation=1 AND settings_digest IS NULL;
IF NOT FOUND THEN RAISE EXCEPTION 'HIBP profile enrollment precondition'; END IF;
END $$;`
	m, err := migrations.NewMigration(s.Version, "identity_risk_hibp_configuration_enrolled", migrations.TransactionModeDefault, sql, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	return []migrations.Migration{m}, nil
}

const hibpConfigurationSchemaSQL = `SET LOCAL lock_timeout='2s';
ALTER TABLE @schema@.hibp_cache_profiles
 ADD COLUMN configuration_generation numeric(20,0) NOT NULL DEFAULT 1,
 ADD COLUMN settings_digest bytea;
ALTER TABLE @schema@.hibp_cache_profiles ADD CONSTRAINT hibp_configured_profile CHECK(
 configuration_generation BETWEEN 1 AND 18446744073709551615 AND
 ((settings_digest IS NULL AND configuration_generation=1) OR
  (settings_digest IS NOT NULL AND octet_length(settings_digest)=32))) NOT VALID;
ALTER TABLE @schema@.hibp_cache_resets
 ADD COLUMN before_configuration_version text COLLATE "C",
 ADD COLUMN before_settings_digest bytea,
 ADD COLUMN settings_digest bytea,
 ADD COLUMN before_configuration_generation numeric(20,0),
 ADD COLUMN after_configuration_generation numeric(20,0);
-- Historical effects retain their original concrete provider version. They
-- reference the stable native profile, not its now-changeable current version.
DO $$ DECLARE original_fk name; BEGIN
 SELECT conname INTO STRICT original_fk FROM pg_catalog.pg_constraint
 WHERE conrelid='@schema@.hibp_cache_resets'::regclass AND contype='f'
 AND confrelid='@schema@.hibp_cache_profiles'::regclass;
 EXECUTE format('ALTER TABLE @schema@.hibp_cache_resets DROP CONSTRAINT %I',original_fk);
END $$;
ALTER TABLE @schema@.hibp_cache_resets ADD CONSTRAINT hibp_profile_effect_owner_ref
 FOREIGN KEY(tenant_id,profile_id) REFERENCES @schema@.hibp_cache_profiles(tenant_id,profile_id) NOT VALID;
ALTER TABLE @schema@.hibp_cache_resets DROP CONSTRAINT hibp_cache_resets_command_operation_check;
ALTER TABLE @schema@.hibp_cache_resets ADD CONSTRAINT hibp_cache_effect_kind CHECK(
 octet_length(configuration_version) BETWEEN 1 AND 64 AND
 ((command_operation='identity.risk.hibp-cache-reset' AND before_configuration_version IS NULL
   AND before_settings_digest IS NULL AND settings_digest IS NULL AND before_configuration_generation IS NULL AND after_configuration_generation IS NULL)
 OR (command_operation='identity.risk.hibp-configuration-change'
   AND before_configuration_version IS NOT NULL AND octet_length(before_configuration_version) BETWEEN 1 AND 64
   AND before_configuration_version<>configuration_version
   AND before_settings_digest IS NOT NULL AND octet_length(before_settings_digest)=32
   AND settings_digest IS NOT NULL AND octet_length(settings_digest)=32 AND settings_digest<>before_settings_digest
   AND before_configuration_generation IS NOT NULL AND before_configuration_generation BETWEEN 1 AND 18446744073709551614
   AND after_configuration_generation IS NOT NULL AND after_configuration_generation=before_configuration_generation+1))) NOT VALID;
CREATE OR REPLACE FUNCTION @schema@.hibp_cache_profile_sequential() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
 IF TG_OP='DELETE' THEN RAISE EXCEPTION 'retained HIBP profile'; END IF;
 IF (NEW.tenant_id,NEW.profile_id,NEW.policy_id,NEW.policy_version,NEW.authority_namespace)
    IS DISTINCT FROM (OLD.tenant_id,OLD.profile_id,OLD.policy_id,OLD.policy_version,OLD.authority_namespace) THEN
  RAISE EXCEPTION 'immutable HIBP profile scope';
 END IF;
 -- Only the explicit installation source enrolls a previously unbound Client.
 -- No native traffic command uses this revision-preserving transition.
 IF OLD.settings_digest IS NULL AND NEW.settings_digest IS NOT NULL
    AND OLD.configuration_generation=1 AND NEW.configuration_generation=1
    AND (NEW.revision,NEW.last_command_id,NEW.last_event_id,NEW.configuration_version)
       IS NOT DISTINCT FROM (OLD.revision,OLD.last_command_id,OLD.last_event_id,OLD.configuration_version) THEN
  RETURN NEW;
 END IF;
 IF OLD.revision=18446744073709551615 OR NEW.revision<>OLD.revision+1 THEN
  RAISE EXCEPTION 'invalid HIBP profile successor';
 END IF;
 IF NEW.configuration_version IS DISTINCT FROM OLD.configuration_version OR NEW.settings_digest IS DISTINCT FROM OLD.settings_digest THEN
  IF OLD.settings_digest IS NULL OR NEW.settings_digest IS NULL OR
     OLD.configuration_generation=18446744073709551615 OR NEW.configuration_generation<>OLD.configuration_generation+1 OR
     NEW.configuration_version=OLD.configuration_version OR NEW.settings_digest=OLD.settings_digest THEN
   RAISE EXCEPTION 'invalid HIBP concrete configuration transition';
  END IF;
 ELSIF NEW.configuration_generation<>OLD.configuration_generation THEN
  RAISE EXCEPTION 'reset cannot change HIBP configuration generation';
 END IF;
 RETURN NEW;
END $$;`
