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

// CaptchaSiteConfigurationMigrationSource expands the SAME retained site table.
// Install before selecting the configuration-change profile. Original migration
// bytes/history are unchanged; old disable-only rows/code remain compatible.
// Bounded metadata locks and NOT VALID checks/FK avoid scanning existing rows.
type CaptchaSiteConfigurationMigrationSource struct {
	Schema  string
	Version migrations.Version
}

func (s CaptchaSiteConfigurationMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || !validSchema(s.Schema) || s.Version == 0 || s.Version > migrations.Version(math.MaxInt64) {
		return nil, identity.InvalidInputError{Field: "captcha_site_configuration_migration"}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	sql := strings.ReplaceAll(captchaConfigurationSchemaSQL, "@schema@", pgx.Identifier{s.Schema}.Sanitize())
	m, err := migrations.NewMigration(s.Version, "identity_risk_captcha_site_configuration", migrations.TransactionModeDefault, sql, "")
	if err != nil {
		return nil, err
	}
	return []migrations.Migration{m}, nil
}

// CaptchaSiteVerifierProvisioningSource is explicit trusted genesis for one NEW
// site with reviewed current verifier custody. It cannot update/enroll an old
// site or revive a disabled row. The keyed native identity is restricted SQL
// retention metadata, not public evidence. Do not log migration SQL.
type CaptchaSiteVerifierProvisioningSource struct {
	Change  *CaptchaSiteConfigurationChange
	Version migrations.Version
}

func (s CaptchaSiteVerifierProvisioningSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || s.Change == nil || s.Change.site == nil || s.Change.successor || s.Version == 0 || s.Version > migrations.Version(math.MaxInt64) {
		return nil, identity.InvalidInputError{Field: "captcha_site_verifier_provisioning"}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	c := s.Change
	a := c.site.config
	quote := func(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }
	id, _ := base64.RawURLEncoding.DecodeString(string(a.SiteID))
	sql := `SET LOCAL lock_timeout='2s';SET LOCAL statement_timeout='5s'; INSERT INTO ` + c.site.schema + `.captcha_site_authority(tenant_id,site_id,provider,site,api_profile,configuration_version,revision,enabled,verifier_key_version,verifier_binding) VALUES(` + quote(string(a.TenantID)) + `,decode('` + hex.EncodeToString(id) + `','hex'),` + quote(a.Provider) + `,` + quote(a.Site) + `,` + quote(a.APIProfile) + `,` + quote(a.ConfigurationVersion) + `,1,true,` + strconv.FormatUint(uint64(c.before.Version), 10) + `,decode('` + hex.EncodeToString(c.before.Commitment[:]) + `','hex'));`
	m, err := migrations.NewMigration(s.Version, "identity_risk_captcha_site_verifier_provisioned", migrations.TransactionModeDefault, sql, "")
	if err != nil {
		return nil, err
	}
	return []migrations.Migration{m}, nil
}

func (CaptchaSiteVerifierProvisioningSource) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "postgres.CaptchaSiteVerifierProvisioningSource(redacted)")
}
func (CaptchaSiteVerifierProvisioningSource) MarshalJSON() ([]byte, error) {
	return nil, risk.ErrSensitiveSerialization
}
func (CaptchaSiteVerifierProvisioningSource) MarshalText() ([]byte, error) {
	return nil, risk.ErrSensitiveSerialization
}

const captchaConfigurationSchemaSQL = `SET LOCAL lock_timeout='2s';
SET LOCAL statement_timeout='5s';
ALTER TABLE @schema@.captcha_site_authority
 ADD COLUMN verifier_key_version bigint,
 ADD COLUMN verifier_binding bytea,
 ADD COLUMN configuration_command_id bytea,
 ADD COLUMN configuration_event_id bytea,
 ADD COLUMN configuration_operation text COLLATE "C" NOT NULL DEFAULT 'identity.risk.captcha-site-configuration-change',
 DROP CONSTRAINT captcha_site_authority_check,
 ADD CONSTRAINT captcha_site_verifier_pair CHECK((verifier_key_version IS NULL AND verifier_binding IS NULL) OR
   (verifier_key_version IS NOT NULL AND verifier_binding IS NOT NULL AND verifier_key_version BETWEEN 1 AND 4294967295 AND octet_length(verifier_binding)=32)) NOT VALID,
 ADD CONSTRAINT captcha_site_configuration_operation CHECK(configuration_operation='identity.risk.captcha-site-configuration-change') NOT VALID,
 ADD CONSTRAINT captcha_site_configuration_link CHECK((configuration_command_id IS NULL AND configuration_event_id IS NULL) OR
   (configuration_command_id IS NOT NULL AND configuration_event_id IS NOT NULL AND octet_length(configuration_command_id)=16 AND octet_length(configuration_event_id)=16 AND configuration_command_id<>configuration_event_id)) NOT VALID,
 ADD CONSTRAINT captcha_site_configuration_command FOREIGN KEY(configuration_command_id,tenant_id,configuration_operation) REFERENCES identity.commands(command_id,tenant_id,purpose) NOT VALID,
 ADD CONSTRAINT captcha_site_authority_state CHECK(
  (revision=1 AND enabled AND disabled_command_id IS NULL AND disabled_event_id IS NULL AND configuration_command_id IS NULL AND configuration_event_id IS NULL) OR
  (revision=2 AND NOT enabled AND disabled_command_id IS NOT NULL AND disabled_event_id IS NOT NULL AND disabled_event_id<>disabled_command_id AND configuration_command_id IS NULL AND configuration_event_id IS NULL) OR
  (revision=2 AND enabled AND disabled_command_id IS NULL AND disabled_event_id IS NULL AND verifier_key_version IS NOT NULL AND verifier_binding IS NOT NULL AND configuration_command_id IS NOT NULL AND configuration_event_id IS NOT NULL)) NOT VALID;
CREATE OR REPLACE FUNCTION @schema@.captcha_site_disable_only() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
 IF TG_OP='DELETE' THEN RAISE EXCEPTION 'retained CAPTCHA site authority'; END IF;
 IF (NEW.tenant_id,NEW.site_id,NEW.provider,NEW.site,NEW.api_profile,NEW.configuration_version,NEW.command_operation,NEW.configuration_operation) IS DISTINCT FROM
    (OLD.tenant_id,OLD.site_id,OLD.provider,OLD.site,OLD.api_profile,OLD.configuration_version,OLD.command_operation,OLD.configuration_operation) OR
    OLD.revision<>1 OR NOT OLD.enabled OR NEW.revision<>2 THEN
  RAISE EXCEPTION 'invalid CAPTCHA site transition';
 END IF;
 IF NOT NEW.enabled THEN
  IF (NEW.verifier_key_version,NEW.verifier_binding,NEW.configuration_command_id,NEW.configuration_event_id) IS DISTINCT FROM
     (OLD.verifier_key_version,OLD.verifier_binding,OLD.configuration_command_id,OLD.configuration_event_id) THEN
   RAISE EXCEPTION 'invalid CAPTCHA site disable';
  END IF;
 ELSE
  IF OLD.verifier_key_version IS NULL OR OLD.verifier_binding IS NULL OR
     NEW.verifier_key_version IS DISTINCT FROM OLD.verifier_key_version OR NEW.verifier_binding IS NOT DISTINCT FROM OLD.verifier_binding OR
     NEW.disabled_command_id IS NOT NULL OR NEW.disabled_event_id IS NOT NULL OR
     NEW.configuration_command_id IS NULL OR NEW.configuration_event_id IS NULL THEN
   RAISE EXCEPTION 'invalid CAPTCHA verifier transition';
  END IF;
 END IF;
 RETURN NEW;
END $$;`
