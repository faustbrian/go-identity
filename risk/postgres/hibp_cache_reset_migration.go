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

// HIBPCacheResetMigrationSource installs two empty native domain tables after
// Kernel commands. Choose a new permanent migration version. Existing risk,
// command, audit and outbox history/checksums are unchanged. Install this schema
// and explicit genesis before runtime selection; traffic cannot bootstrap it.
type HIBPCacheResetMigrationSource struct {
	Schema  string
	Version migrations.Version
}

func (s HIBPCacheResetMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || !validSchema(s.Schema) || s.Version == 0 || s.Version > migrations.Version(math.MaxInt64) {
		return nil, identity.InvalidInputError{Field: "hibp_cache_migration"}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	sql := strings.ReplaceAll(hibpCacheResetSchemaSQL, "@schema@", pgx.Identifier{s.Schema}.Sanitize())
	m, err := migrations.NewMigration(s.Version, "identity_risk_hibp_cache_reset", migrations.TransactionModeDefault, sql, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	return []migrations.Migration{m}, nil
}

// HIBPCacheResetProvisioningSource explicitly provisions one opaque profile at
// revision one. It is not a request path or an upsert; conflicting existing state
// fails rather than resetting its revision or reviving historical control.
type HIBPCacheResetProvisioningSource struct {
	Config  HIBPCacheResetAuthorityConfig
	Version migrations.Version
}

func (s HIBPCacheResetProvisioningSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	a, err := NewHIBPCacheResetAuthority(s.Config)
	if ctx == nil || err != nil || s.Version == 0 || s.Version > migrations.Version(math.MaxInt64) {
		return nil, identity.InvalidInputError{Field: "hibp_cache_provisioning"}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	id, _ := base64.RawURLEncoding.DecodeString(string(a.config.ProfileID))
	// Hex text admission avoids dependence on string-literal escape settings.
	text := func(v string) string {
		return "convert_from(decode('" + hex.EncodeToString([]byte(v)) + "','hex'),'UTF8')"
	}
	sql := `SET LOCAL lock_timeout='2s'; INSERT INTO ` + a.schema + `.hibp_cache_profiles(tenant_id,profile_id,configuration_version,policy_id,policy_version,authority_namespace,revision) VALUES(` +
		text(string(a.config.TenantID)) + `,decode('` + hex.EncodeToString(id) + `','hex'),` + text(a.config.ConfigurationVersion) + `,` + text(a.config.PolicyID) + `,` + strconv.FormatUint(a.config.PolicyVersion, 10) + `,` + text(a.config.AuthorityNamespace) + `,1);`
	m, err := migrations.NewMigration(s.Version, "identity_risk_hibp_cache_profile_provisioned", migrations.TransactionModeDefault, sql, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	return []migrations.Migration{m}, nil
}

const hibpCacheResetSchemaSQL = `SET LOCAL lock_timeout='2s';
CREATE SCHEMA IF NOT EXISTS @schema@;
CREATE TABLE @schema@.hibp_cache_profiles(
 tenant_id text COLLATE "C" NOT NULL CHECK(tenant_id ~ '^[A-Za-z0-9_-]{22}$'),
 profile_id bytea NOT NULL CHECK(octet_length(profile_id)=16),
 configuration_version text COLLATE "C" NOT NULL CHECK(octet_length(configuration_version) BETWEEN 1 AND 64),
 policy_id text COLLATE "C" NOT NULL CHECK(octet_length(policy_id) BETWEEN 1 AND 128),
 policy_version numeric(20,0) NOT NULL CHECK(policy_version BETWEEN 1 AND 18446744073709551615),
 authority_namespace text COLLATE "C" NOT NULL CHECK(octet_length(authority_namespace) BETWEEN 1 AND 128),
 revision numeric(20,0) NOT NULL CHECK(revision BETWEEN 1 AND 18446744073709551615),
 last_command_id bytea CHECK(octet_length(last_command_id)=16),
 last_event_id bytea CHECK(octet_length(last_event_id)=16),
 PRIMARY KEY(tenant_id,profile_id),
 UNIQUE(tenant_id,profile_id,configuration_version,policy_id,policy_version,authority_namespace),
 CHECK((revision=1 AND last_command_id IS NULL AND last_event_id IS NULL) OR
       (revision>1 AND last_command_id IS NOT NULL AND last_event_id IS NOT NULL AND last_event_id<>last_command_id))
);
CREATE TABLE @schema@.hibp_cache_resets(
 tenant_id text COLLATE "C" NOT NULL,
 profile_id bytea NOT NULL,
 configuration_version text COLLATE "C" NOT NULL,
 policy_id text COLLATE "C" NOT NULL,
 policy_version numeric(20,0) NOT NULL,
 authority_namespace text COLLATE "C" NOT NULL,
 before_version numeric(20,0) NOT NULL CHECK(before_version BETWEEN 1 AND 18446744073709551614),
 after_version numeric(20,0) NOT NULL CHECK(after_version=before_version+1),
 command_id bytea NOT NULL CHECK(octet_length(command_id)=16),
 event_id bytea NOT NULL UNIQUE CHECK(octet_length(event_id)=16 AND event_id<>command_id),
 actor_id bytea NOT NULL CHECK(octet_length(actor_id)=16),
 actor_epoch numeric(20,0) NOT NULL CHECK(actor_epoch BETWEEN 1 AND 18446744073709551615),
 command_operation text COLLATE "C" NOT NULL DEFAULT 'identity.risk.hibp-cache-reset' CHECK(command_operation='identity.risk.hibp-cache-reset'),
 PRIMARY KEY(tenant_id,command_id),
 UNIQUE(tenant_id,profile_id,after_version),
 UNIQUE(tenant_id,profile_id,command_id,event_id,after_version),
 FOREIGN KEY(tenant_id,profile_id,configuration_version,policy_id,policy_version,authority_namespace)
  REFERENCES @schema@.hibp_cache_profiles(tenant_id,profile_id,configuration_version,policy_id,policy_version,authority_namespace),
 FOREIGN KEY(command_id,tenant_id,command_operation) REFERENCES identity.commands(command_id,tenant_id,purpose)
);
ALTER TABLE @schema@.hibp_cache_profiles ADD CONSTRAINT hibp_cache_current_effect
 FOREIGN KEY(tenant_id,profile_id,last_command_id,last_event_id,revision)
 REFERENCES @schema@.hibp_cache_resets(tenant_id,profile_id,command_id,event_id,after_version)
 DEFERRABLE INITIALLY DEFERRED;
CREATE FUNCTION @schema@.hibp_cache_profile_sequential() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
 IF TG_OP='DELETE' THEN RAISE EXCEPTION 'retained HIBP profile'; END IF;
 IF (NEW.tenant_id,NEW.profile_id,NEW.configuration_version,NEW.policy_id,NEW.policy_version,NEW.authority_namespace)
    IS DISTINCT FROM (OLD.tenant_id,OLD.profile_id,OLD.configuration_version,OLD.policy_id,OLD.policy_version,OLD.authority_namespace)
    OR OLD.revision=18446744073709551615 OR NEW.revision<>OLD.revision+1 THEN
  RAISE EXCEPTION 'invalid HIBP cache transition';
 END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER hibp_cache_profile_sequential BEFORE UPDATE OR DELETE ON @schema@.hibp_cache_profiles
 FOR EACH ROW EXECUTE FUNCTION @schema@.hibp_cache_profile_sequential();
CREATE FUNCTION @schema@.hibp_cache_effect_immutable() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
 RAISE EXCEPTION 'retained HIBP cache effect';
END $$;
CREATE TRIGGER hibp_cache_effect_immutable BEFORE UPDATE OR DELETE ON @schema@.hibp_cache_resets
 FOR EACH ROW EXECUTE FUNCTION @schema@.hibp_cache_effect_immutable();`
