package postgres

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"math"
	"strings"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/jackc/pgx/v5"
)

// CaptchaSiteAuthorityMigrationSource adds one empty native authority table.
// Allocate a new version after the existing risk namespace and kernel schema.
// Ship/install before selecting the runtime profile. It does not import old
// traffic or turn any replay scope into an enabled site. Forward-only; all
// existing tables/history remain unchanged. The new-table indexes cannot scan
// or block existing site/evidence traffic. Zero and nil context are invalid.
type CaptchaSiteAuthorityMigrationSource struct {
	Schema  string
	Version migrations.Version
}

// Load returns bounded transactional DDL with no destructive reversal.
func (s CaptchaSiteAuthorityMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || !validSchema(s.Schema) || s.Version == 0 || s.Version > migrations.Version(math.MaxInt64) {
		return nil, identity.InvalidInputError{Field: "captcha_site_migration"}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	sql := strings.ReplaceAll(captchaSiteSchemaSQL, "@schema@", pgx.Identifier{s.Schema}.Sanitize())
	m, err := migrations.NewMigration(s.Version, "identity_risk_captcha_site_authority", migrations.TransactionModeDefault, sql, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	return []migrations.Migration{m}, nil
}

// CaptchaSiteProvisioningSource provisions exactly the selected trusted site at
// revision one, separately from schema. It contains no secrets. It is not a
// generic registration API: an existing/conflicting or disabled site fails
// rather than being silently re-enabled. Allocate a permanent distinct version.
type CaptchaSiteProvisioningSource struct {
	Config  CaptchaSiteAuthorityConfig
	Version migrations.Version
}

// Load builds one bounded genesis insert, not a backfill or traffic-driven write.
func (s CaptchaSiteProvisioningSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	a, err := NewCaptchaSiteAuthority(s.Config)
	if ctx == nil || err != nil || s.Version == 0 || s.Version > migrations.Version(math.MaxInt64) {
		return nil, identity.InvalidInputError{Field: "captcha_site_provisioning"}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	quote := func(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }
	id, _ := base64.RawURLEncoding.DecodeString(string(a.config.SiteID))
	sql := `SET LOCAL lock_timeout='2s'; INSERT INTO ` + a.schema + `.captcha_site_authority(tenant_id,site_id,provider,site,api_profile,configuration_version,revision,enabled) VALUES(` + quote(string(a.config.TenantID)) + `,decode('` + hex.EncodeToString(id) + `','hex'),` + quote(a.config.Provider) + `,` + quote(a.config.Site) + `,` + quote(a.config.APIProfile) + `,` + quote(a.config.ConfigurationVersion) + `,1,true);`
	m, err := migrations.NewMigration(s.Version, "identity_risk_captcha_site_provisioned", migrations.TransactionModeDefault, sql, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	return []migrations.Migration{m}, nil
}

const captchaSiteSchemaSQL = `SET LOCAL lock_timeout='2s';
CREATE TABLE @schema@.captcha_site_authority(
 tenant_id text COLLATE "C" NOT NULL CHECK(tenant_id ~ '^[A-Za-z0-9_-]{22}$'),
 site_id bytea NOT NULL CHECK(octet_length(site_id)=16),
 provider text COLLATE "C" NOT NULL CHECK(provider IN('recaptcha','turnstile','hcaptcha','captchafox')),
 site text COLLATE "C" NOT NULL CHECK(octet_length(site) BETWEEN 1 AND 512),
 api_profile text COLLATE "C" NOT NULL CHECK(octet_length(api_profile) BETWEEN 1 AND 128),
 configuration_version text COLLATE "C" NOT NULL CHECK(octet_length(configuration_version) BETWEEN 1 AND 64),
 revision numeric NOT NULL CHECK(revision IN(1,2) AND scale(revision)=0),
 enabled boolean NOT NULL,
 disabled_command_id bytea CHECK(octet_length(disabled_command_id)=16),
 disabled_event_id bytea CHECK(octet_length(disabled_event_id)=16),
 command_operation text COLLATE "C" NOT NULL DEFAULT 'identity.risk.captcha-site-disable' CHECK(command_operation='identity.risk.captcha-site-disable'),
 PRIMARY KEY(tenant_id,site_id),
 UNIQUE(tenant_id,provider,site,api_profile,configuration_version),
 UNIQUE(disabled_event_id),
 FOREIGN KEY(disabled_command_id,tenant_id,command_operation) REFERENCES identity.commands(command_id,tenant_id,purpose),
 CHECK((revision=1 AND enabled AND disabled_command_id IS NULL AND disabled_event_id IS NULL) OR
       (revision=2 AND NOT enabled AND disabled_command_id IS NOT NULL AND disabled_event_id IS NOT NULL AND disabled_event_id<>disabled_command_id))
);
CREATE FUNCTION @schema@.captcha_site_disable_only() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
 IF TG_OP='DELETE' THEN RAISE EXCEPTION 'retained CAPTCHA site authority'; END IF;
 IF (NEW.tenant_id,NEW.site_id,NEW.provider,NEW.site,NEW.api_profile,NEW.configuration_version,NEW.command_operation) IS DISTINCT FROM
    (OLD.tenant_id,OLD.site_id,OLD.provider,OLD.site,OLD.api_profile,OLD.configuration_version,OLD.command_operation) OR
    OLD.revision<>1 OR NOT OLD.enabled OR NEW.revision<>2 OR NEW.enabled THEN
  RAISE EXCEPTION 'invalid CAPTCHA site transition';
 END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER captcha_site_disable_only BEFORE UPDATE OR DELETE ON @schema@.captcha_site_authority
 FOR EACH ROW EXECUTE FUNCTION @schema@.captcha_site_disable_only();`
