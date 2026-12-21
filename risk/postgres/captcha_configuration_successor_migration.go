package postgres

import (
	"context"
	"math"
	"strings"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/jackc/pgx/v5"
)

// CaptchaSiteConfigurationSuccessorMigrationSource appends same-owner immutable
// participant effect evidence and an exact configuration-only 2 to 3 CAS arm.
// Install after configuration and any selected secret schema. Existing rows,
// migration bytes and the legacy 1 to 2 trigger function are unchanged. Apply
// both phases and upgrade recovery readers before selecting the new profile.
// No backfill or new command/result journal is introduced.
type CaptchaSiteConfigurationSuccessorMigrationSource struct {
	Schema            string
	Version           migrations.Version
	ValidationVersion migrations.Version
}

func (s CaptchaSiteConfigurationSuccessorMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || !validSchema(s.Schema) || s.Version == 0 || s.ValidationVersion <= s.Version || s.ValidationVersion > migrations.Version(math.MaxInt64) {
		return nil, identity.InvalidInputError{Field: "captcha_configuration_successor_migration"}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	replace := func(sql string) string {
		return strings.ReplaceAll(sql, "@schema@", pgx.Identifier{s.Schema}.Sanitize())
	}
	install, err := migrations.NewMigration(s.Version, "identity_risk_captcha_configuration_successor", migrations.TransactionModeDefault, replace(captchaConfigurationSuccessorSchemaSQL), "")
	if err != nil {
		return nil, err
	}
	validate, err := migrations.NewMigration(s.ValidationVersion, "identity_risk_captcha_configuration_successor_validate", migrations.TransactionModeDefault, replace(`SET LOCAL lock_timeout='2s'; SET LOCAL statement_timeout='5s'; ALTER TABLE @schema@.captcha_site_authority VALIDATE CONSTRAINT captcha_site_authority_revision_check, VALIDATE CONSTRAINT captcha_site_authority_state;`), "")
	if err != nil {
		return nil, err
	}
	return []migrations.Migration{install, validate}, nil
}

const captchaConfigurationSuccessorSchemaSQL = `SET LOCAL lock_timeout='2s';
SET LOCAL statement_timeout='5s';
CREATE TABLE @schema@.captcha_configuration_effects (
 tenant_id text COLLATE "C" NOT NULL,
 site_id bytea NOT NULL CHECK(octet_length(site_id)=16),
 command_id bytea NOT NULL CHECK(octet_length(command_id)=16),
 event_id bytea NOT NULL CHECK(octet_length(event_id)=16 AND event_id<>command_id),
 operation text COLLATE "C" NOT NULL DEFAULT 'identity.risk.captcha-site-configuration-change'
  CHECK(operation='identity.risk.captcha-site-configuration-change'),
 after_revision smallint NOT NULL CHECK(after_revision IN(2,3)),
 verifier_key_version bigint NOT NULL CHECK(verifier_key_version BETWEEN 1 AND 4294967295),
 verifier_binding bytea NOT NULL CHECK(octet_length(verifier_binding)=32),
 PRIMARY KEY(tenant_id,site_id,command_id),
 UNIQUE(tenant_id,site_id,after_revision),
 FOREIGN KEY(tenant_id,site_id) REFERENCES @schema@.captcha_site_authority(tenant_id,site_id),
 FOREIGN KEY(command_id,tenant_id,operation) REFERENCES identity.commands(command_id,tenant_id,purpose)
);
CREATE FUNCTION @schema@.captcha_configuration_effect_immutable() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
 RAISE EXCEPTION 'retained CAPTCHA configuration effect';
END $$;
CREATE TRIGGER captcha_configuration_effect_immutable BEFORE UPDATE OR DELETE ON @schema@.captcha_configuration_effects
 FOR EACH ROW EXECUTE FUNCTION @schema@.captcha_configuration_effect_immutable();
DO $upgrade$
DECLARE target regclass := '@schema@.captcha_site_authority'::regclass; prior_state text; secret_guard text := '';
BEGIN
 SELECT pg_get_expr(conbin,conrelid) INTO prior_state FROM pg_constraint
  WHERE conrelid=target AND conname='captcha_site_authority_state' AND contype='c';
 IF prior_state IS NULL THEN RAISE EXCEPTION 'CAPTCHA configuration schema prerequisite missing'; END IF;
 IF EXISTS(SELECT 1 FROM pg_attribute WHERE attrelid=target AND attname='secret_rotation_command_id' AND NOT attisdropped) THEN
  IF NOT EXISTS(SELECT 1 FROM pg_attribute WHERE attrelid=target AND attname='secret_rotation_event_id' AND NOT attisdropped) THEN
   RAISE EXCEPTION 'CAPTCHA secret schema prerequisite incomplete';
  END IF;
  secret_guard := ' AND secret_rotation_command_id IS NULL AND secret_rotation_event_id IS NULL';
 END IF;
 EXECUTE format('ALTER TABLE %s DROP CONSTRAINT captcha_site_authority_revision_check,
 ADD CONSTRAINT captcha_site_authority_revision_check CHECK(revision IN(1,2,3) AND scale(revision)=0) NOT VALID,
 DROP CONSTRAINT captcha_site_authority_state,
 ADD CONSTRAINT captcha_site_authority_state CHECK((revision IN(1,2) AND (%s)) OR
 (revision=3 AND enabled AND disabled_command_id IS NULL AND disabled_event_id IS NULL
  AND verifier_key_version IS NOT NULL AND verifier_binding IS NOT NULL
  AND configuration_command_id IS NOT NULL AND configuration_event_id IS NOT NULL %s)) NOT VALID',target,prior_state,secret_guard);
END $upgrade$;
CREATE FUNCTION @schema@.captcha_configuration_successor_only() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
 IF OLD.revision<>2 OR NEW.revision<>3 OR NOT OLD.enabled OR NOT NEW.enabled
  OR OLD.configuration_command_id IS NULL OR OLD.configuration_event_id IS NULL
  OR NEW.configuration_command_id IS NULL OR NEW.configuration_event_id IS NULL
  OR NEW.configuration_command_id=OLD.configuration_command_id OR NEW.configuration_event_id=OLD.configuration_event_id
  OR NEW.verifier_binding IS NOT DISTINCT FROM OLD.verifier_binding
  OR (to_jsonb(NEW)-ARRAY['revision','verifier_binding','configuration_command_id','configuration_event_id']) IS DISTINCT FROM
     (to_jsonb(OLD)-ARRAY['revision','verifier_binding','configuration_command_id','configuration_event_id']) THEN
  RAISE EXCEPTION 'invalid CAPTCHA configuration successor';
 END IF;
 IF NOT EXISTS(SELECT 1 FROM @schema@.captcha_configuration_effects WHERE tenant_id=OLD.tenant_id AND site_id=OLD.site_id
  AND command_id=OLD.configuration_command_id AND event_id=OLD.configuration_event_id AND after_revision=2
  AND verifier_key_version=OLD.verifier_key_version AND verifier_binding=OLD.verifier_binding)
 OR NOT EXISTS(SELECT 1 FROM @schema@.captcha_configuration_effects WHERE tenant_id=NEW.tenant_id AND site_id=NEW.site_id
  AND command_id=NEW.configuration_command_id AND event_id=NEW.configuration_event_id AND after_revision=3
  AND verifier_key_version=NEW.verifier_key_version AND verifier_binding=NEW.verifier_binding) THEN
  RAISE EXCEPTION 'CAPTCHA configuration participant evidence missing';
 END IF;
 RETURN NEW;
END $$;
DROP TRIGGER captcha_site_disable_only ON @schema@.captcha_site_authority;
CREATE TRIGGER captcha_site_disable_only BEFORE DELETE ON @schema@.captcha_site_authority
 FOR EACH ROW EXECUTE FUNCTION @schema@.captcha_site_disable_only();
CREATE TRIGGER captcha_site_initial_update BEFORE UPDATE ON @schema@.captcha_site_authority
 FOR EACH ROW WHEN(OLD.revision=1) EXECUTE FUNCTION @schema@.captcha_site_disable_only();
CREATE TRIGGER captcha_configuration_successor_update BEFORE UPDATE ON @schema@.captcha_site_authority
 FOR EACH ROW WHEN(OLD.revision<>1) EXECUTE FUNCTION @schema@.captcha_configuration_successor_only();`
