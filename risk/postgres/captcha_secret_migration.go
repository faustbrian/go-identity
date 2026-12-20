package postgres

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"math"
	"strconv"
	"strings"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/risk"
	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/jackc/pgx/v5"
)

// CaptchaSiteSecretMigrationSource expands the SAME native site table after
// CaptchaSiteConfigurationMigrationSource. It installs no runtime selection,
// credential, replay key or backfill. Metadata locks and statements are bounded;
// nullable columns and NOT VALID constraints avoid scanning existing history.
// Install before selecting the provider-secret profile. Earlier SQL is unchanged.
type CaptchaSiteSecretMigrationSource struct {
	Schema  string
	Version migrations.Version
}

func (s CaptchaSiteSecretMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || !validSchema(s.Schema) || s.Version == 0 || s.Version > migrations.Version(math.MaxInt64) {
		return nil, identity.InvalidInputError{Field: "captcha_site_secret_migration"}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	sql := strings.ReplaceAll(captchaSecretSchemaSQL, "@schema@", pgx.Identifier{s.Schema}.Sanitize())
	m, err := migrations.NewMigration(s.Version, "identity_risk_captcha_site_secret_rotation", migrations.TransactionModeDefault, sql, "")
	if err != nil {
		return nil, err
	}
	return []migrations.Migration{m}, nil
}

// CaptchaSiteSecretProvisioningSource is explicit trusted genesis for one NEW
// site with actual provider-bound current custody. It cannot enroll an old row,
// rewrite authority or re-enable disabled history. No raw credential is stored;
// keyed verifier linkage is restricted native SQL metadata, never public output.
type CaptchaSiteSecretProvisioningSource struct {
	Rotation *CaptchaSiteSecretRotation
	Version  migrations.Version
}

func (s CaptchaSiteSecretProvisioningSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || s.Rotation == nil || s.Rotation.site == nil || s.Version == 0 || s.Version > migrations.Version(math.MaxInt64) {
		return nil, identity.InvalidInputError{Field: "captcha_site_secret_provisioning"}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	c := s.Rotation
	a := c.site.config
	quote := func(value string) string { return "'" + strings.ReplaceAll(value, "'", "''") + "'" }
	id, _ := base64.RawURLEncoding.DecodeString(string(a.SiteID))
	sql := `SET LOCAL lock_timeout='2s';SET LOCAL statement_timeout='5s'; INSERT INTO ` + c.site.schema + `.captcha_site_authority(tenant_id,site_id,provider,site,api_profile,configuration_version,revision,enabled,verifier_key_version,verifier_binding) VALUES(` + quote(string(a.TenantID)) + `,decode('` + hex.EncodeToString(id) + `','hex'),` + quote(a.Provider) + `,` + quote(a.Site) + `,` + quote(a.APIProfile) + `,` + quote(a.ConfigurationVersion) + `,1,true,` + strconv.FormatUint(uint64(c.before.Version), 10) + `,decode('` + hex.EncodeToString(c.before.Commitment[:]) + `','hex'));`
	m, err := migrations.NewMigration(s.Version, "identity_risk_captcha_site_secret_provisioned", migrations.TransactionModeDefault, sql, "")
	if err != nil {
		return nil, err
	}
	return []migrations.Migration{m}, nil
}

func (CaptchaSiteSecretProvisioningSource) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "postgres.CaptchaSiteSecretProvisioningSource(redacted)")
}
func (CaptchaSiteSecretProvisioningSource) MarshalJSON() ([]byte, error) {
	return nil, risk.ErrSensitiveSerialization
}
func (CaptchaSiteSecretProvisioningSource) MarshalText() ([]byte, error) {
	return nil, risk.ErrSensitiveSerialization
}

const captchaSecretSchemaSQL = `SET LOCAL lock_timeout='2s';
SET LOCAL statement_timeout='5s';
ALTER TABLE @schema@.captcha_site_authority
 ADD COLUMN secret_rotation_command_id bytea,
 ADD COLUMN secret_rotation_event_id bytea,
 ADD COLUMN secret_rotation_operation text COLLATE "C" NOT NULL DEFAULT 'identity.risk.captcha-site-secret-rotate',
 DROP CONSTRAINT captcha_site_authority_state,
 ADD CONSTRAINT captcha_site_secret_operation CHECK(secret_rotation_operation='identity.risk.captcha-site-secret-rotate') NOT VALID,
 ADD CONSTRAINT captcha_site_secret_link CHECK((secret_rotation_command_id IS NULL AND secret_rotation_event_id IS NULL) OR
  (secret_rotation_command_id IS NOT NULL AND secret_rotation_event_id IS NOT NULL AND octet_length(secret_rotation_command_id)=16 AND octet_length(secret_rotation_event_id)=16 AND secret_rotation_command_id<>secret_rotation_event_id)) NOT VALID,
 ADD CONSTRAINT captcha_site_secret_command FOREIGN KEY(secret_rotation_command_id,tenant_id,secret_rotation_operation) REFERENCES identity.commands(command_id,tenant_id,purpose) NOT VALID,
 ADD CONSTRAINT captcha_site_authority_state CHECK(
  (revision=1 AND enabled AND disabled_command_id IS NULL AND disabled_event_id IS NULL AND configuration_command_id IS NULL AND configuration_event_id IS NULL AND secret_rotation_command_id IS NULL AND secret_rotation_event_id IS NULL) OR
  (revision=2 AND NOT enabled AND disabled_command_id IS NOT NULL AND disabled_event_id IS NOT NULL AND disabled_event_id<>disabled_command_id AND configuration_command_id IS NULL AND configuration_event_id IS NULL AND secret_rotation_command_id IS NULL AND secret_rotation_event_id IS NULL) OR
  (revision=2 AND enabled AND disabled_command_id IS NULL AND disabled_event_id IS NULL AND verifier_key_version IS NOT NULL AND verifier_binding IS NOT NULL AND configuration_command_id IS NOT NULL AND configuration_event_id IS NOT NULL AND secret_rotation_command_id IS NULL AND secret_rotation_event_id IS NULL) OR
  (revision=2 AND enabled AND disabled_command_id IS NULL AND disabled_event_id IS NULL AND verifier_key_version IS NOT NULL AND verifier_binding IS NOT NULL AND configuration_command_id IS NULL AND configuration_event_id IS NULL AND secret_rotation_command_id IS NOT NULL AND secret_rotation_event_id IS NOT NULL)) NOT VALID;
CREATE OR REPLACE FUNCTION @schema@.captcha_site_disable_only() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
 IF TG_OP='DELETE' THEN RAISE EXCEPTION 'retained CAPTCHA site authority'; END IF;
 IF (NEW.tenant_id,NEW.site_id,NEW.provider,NEW.site,NEW.api_profile,NEW.configuration_version,NEW.command_operation,NEW.configuration_operation,NEW.secret_rotation_operation) IS DISTINCT FROM
    (OLD.tenant_id,OLD.site_id,OLD.provider,OLD.site,OLD.api_profile,OLD.configuration_version,OLD.command_operation,OLD.configuration_operation,OLD.secret_rotation_operation) OR
    OLD.revision<>1 OR NOT OLD.enabled OR NEW.revision<>2 THEN
  RAISE EXCEPTION 'invalid CAPTCHA site transition';
 END IF;
 IF NOT NEW.enabled THEN
  IF (NEW.verifier_key_version,NEW.verifier_binding,NEW.configuration_command_id,NEW.configuration_event_id,NEW.secret_rotation_command_id,NEW.secret_rotation_event_id) IS DISTINCT FROM
     (OLD.verifier_key_version,OLD.verifier_binding,OLD.configuration_command_id,OLD.configuration_event_id,OLD.secret_rotation_command_id,OLD.secret_rotation_event_id) THEN
   RAISE EXCEPTION 'invalid CAPTCHA site disable';
  END IF;
 ELSE
  IF OLD.verifier_key_version IS NULL OR OLD.verifier_binding IS NULL OR
     NEW.verifier_key_version IS DISTINCT FROM OLD.verifier_key_version OR NEW.verifier_binding IS NOT DISTINCT FROM OLD.verifier_binding OR
     NEW.disabled_command_id IS NOT NULL OR NEW.disabled_event_id IS NOT NULL THEN
   RAISE EXCEPTION 'invalid CAPTCHA verifier transition';
  END IF;
  IF NEW.secret_rotation_command_id IS NOT NULL THEN
   IF NEW.secret_rotation_event_id IS NULL OR NEW.configuration_command_id IS NOT NULL OR NEW.configuration_event_id IS NOT NULL THEN
    RAISE EXCEPTION 'invalid CAPTCHA provider credential transition';
   END IF;
  ELSIF NEW.configuration_command_id IS NULL OR NEW.configuration_event_id IS NULL OR NEW.secret_rotation_event_id IS NOT NULL THEN
   RAISE EXCEPTION 'invalid CAPTCHA configuration transition';
  END IF;
 END IF;
 RETURN NEW;
END $$;`
