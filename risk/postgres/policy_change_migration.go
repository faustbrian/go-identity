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

// RiskPolicyMigrationSource installs two empty native owner tables after the
// existing risk schema and Kernel commands. Choose a new permanent version and
// install before explicit genesis/runtime selection. It rewrites no historical
// migration, command, evidence or counter. DDL waits are bounded to two seconds.
type RiskPolicyMigrationSource struct {
	Schema  string
	Version migrations.Version
}

// Load returns the explicit empty owner schema without IO or historical rewrites.
func (s RiskPolicyMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || !validSchema(s.Schema) || s.Version == 0 || s.Version > migrations.Version(math.MaxInt64) {
		return nil, identity.InvalidInputError{Field: "risk_policy_schema"}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	sql := strings.ReplaceAll(riskPolicySchemaSQL, "@schema@", pgx.Identifier{s.Schema}.Sanitize())
	m, err := migrations.NewMigration(s.Version, "identity_risk_policy_owner", migrations.TransactionModeDefault, sql, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	return []migrations.Migration{m}, nil
}

// RiskPolicyProvisioningSource explicitly installs one actual tenant policy at
// native revision/generation one, without an upsert or runtime bootstrap. One
// selected aggregate per tenant is supported by this finite profile. Existing
// state conflicts rather than resetting policy authority, keys or counter age.
type RiskPolicyProvisioningSource struct {
	Config  RiskPolicyChangeConfig
	Version migrations.Version
}

// Load freezes actual initial policy metadata only; keys never enter SQL.
func (s RiskPolicyProvisioningSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	a, err := NewRiskPolicyChangeAuthority(s.Config)
	if ctx == nil || err != nil || s.Config.Generation != 1 || s.Version == 0 || s.Version > migrations.Version(math.MaxInt64) {
		return nil, identity.InvalidInputError{Field: "risk_policy_genesis"}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	text := func(value string) string {
		return "convert_from(decode('" + hex.EncodeToString([]byte(value)) + "','hex'),'UTF8')"
	}
	id, _ := base64.RawURLEncoding.DecodeString(string(a.config.RiskPolicyID))
	binding := a.config.Current.Binding()
	digest := binding.Digest()
	sql := `SET LOCAL lock_timeout='2s'; INSERT INTO ` + a.schema + `.risk_policies(tenant_id,risk_policy_id,authorization_policy_id,authorization_policy_version,authority_namespace,digest_key_reference,digest_key_generation,policy_version,settings_digest,generation,revision)
VALUES(` + text(string(a.config.TenantID)) + `,decode('` + hex.EncodeToString(id) + `','hex'),` + text(a.config.PolicyID) + `,` + strconv.FormatUint(a.config.PolicyVersion, 10) + `,` + text(a.config.AuthorityNamespace) + `,` + text(a.config.DigestKeyReference) + `,` + strconv.FormatUint(uint64(a.config.DigestKeyGeneration), 10) + `,` + strconv.FormatUint(binding.Version(), 10) + `,decode('` + hex.EncodeToString(digest[:]) + `','hex'),1,1);`
	m, err := migrations.NewMigration(s.Version, "identity_risk_policy_genesis", migrations.TransactionModeDefault, sql, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	return []migrations.Migration{m}, nil
}

const riskPolicySchemaSQL = `SET LOCAL lock_timeout='2s';
CREATE TABLE @schema@.risk_policies(
 tenant_id text COLLATE "C" NOT NULL CHECK(tenant_id ~ '^[A-Za-z0-9_-]{22}$'),
 risk_policy_id bytea NOT NULL CHECK(octet_length(risk_policy_id)=16),
 authorization_policy_id text COLLATE "C" NOT NULL CHECK(octet_length(authorization_policy_id) BETWEEN 1 AND 128),
 authorization_policy_version numeric(20,0) NOT NULL CHECK(authorization_policy_version BETWEEN 1 AND 18446744073709551615),
 authority_namespace text COLLATE "C" NOT NULL CHECK(octet_length(authority_namespace) BETWEEN 1 AND 128),
 digest_key_reference text COLLATE "C" NOT NULL CHECK(octet_length(digest_key_reference) BETWEEN 1 AND 64),
 digest_key_generation bigint NOT NULL CHECK(digest_key_generation BETWEEN 1 AND 4294967295),
 policy_version numeric(20,0) NOT NULL CHECK(policy_version BETWEEN 1 AND 18446744073709551615),
 settings_digest bytea NOT NULL CHECK(octet_length(settings_digest)=32),
 generation numeric(20,0) NOT NULL CHECK(generation BETWEEN 1 AND 18446744073709551615),
 revision numeric(20,0) NOT NULL CHECK(revision BETWEEN 1 AND 18446744073709551615),
 last_command_id bytea CHECK(octet_length(last_command_id)=16),
 last_event_id bytea CHECK(octet_length(last_event_id)=16),
 PRIMARY KEY(tenant_id,risk_policy_id), UNIQUE(tenant_id),
 CHECK((revision=1 AND generation=1 AND last_command_id IS NULL AND last_event_id IS NULL) OR
       (revision>1 AND generation>1 AND last_command_id IS NOT NULL AND last_event_id IS NOT NULL AND last_event_id<>last_command_id))
);
CREATE TABLE @schema@.risk_policy_changes(
 tenant_id text COLLATE "C" NOT NULL,
 risk_policy_id bytea NOT NULL,
 authorization_policy_id text COLLATE "C" NOT NULL,
 authorization_policy_version numeric(20,0) NOT NULL,
 authority_namespace text COLLATE "C" NOT NULL,
 digest_key_reference text COLLATE "C" NOT NULL,
 digest_key_generation bigint NOT NULL,
 before_policy_version numeric(20,0) NOT NULL CHECK(before_policy_version BETWEEN 1 AND 18446744073709551614),
 policy_version numeric(20,0) NOT NULL CHECK(policy_version=before_policy_version+1),
 before_settings_digest bytea NOT NULL CHECK(octet_length(before_settings_digest)=32),
 settings_digest bytea NOT NULL CHECK(octet_length(settings_digest)=32 AND settings_digest<>before_settings_digest),
 before_generation numeric(20,0) NOT NULL CHECK(before_generation BETWEEN 1 AND 18446744073709551614),
 after_generation numeric(20,0) NOT NULL CHECK(after_generation=before_generation+1),
 before_version numeric(20,0) NOT NULL CHECK(before_version BETWEEN 1 AND 18446744073709551614),
 after_version numeric(20,0) NOT NULL CHECK(after_version=before_version+1),
 command_id bytea NOT NULL CHECK(octet_length(command_id)=16),
 event_id bytea NOT NULL UNIQUE CHECK(octet_length(event_id)=16 AND event_id<>command_id),
 actor_id bytea NOT NULL CHECK(octet_length(actor_id)=16),
 actor_epoch numeric(20,0) NOT NULL CHECK(actor_epoch BETWEEN 1 AND 18446744073709551615),
 command_operation text COLLATE "C" NOT NULL DEFAULT 'identity.risk.policy-change' CHECK(command_operation='identity.risk.policy-change'),
 PRIMARY KEY(tenant_id,command_id), UNIQUE(tenant_id,risk_policy_id,after_version),
 UNIQUE(tenant_id,risk_policy_id,command_id,event_id,after_version),
 FOREIGN KEY(tenant_id,risk_policy_id) REFERENCES @schema@.risk_policies(tenant_id,risk_policy_id),
 FOREIGN KEY(command_id,tenant_id,command_operation) REFERENCES identity.commands(command_id,tenant_id,purpose)
);
ALTER TABLE @schema@.risk_policies ADD CONSTRAINT risk_policy_current_effect
 FOREIGN KEY(tenant_id,risk_policy_id,last_command_id,last_event_id,revision)
 REFERENCES @schema@.risk_policy_changes(tenant_id,risk_policy_id,command_id,event_id,after_version)
 DEFERRABLE INITIALLY DEFERRED;
CREATE FUNCTION @schema@.risk_policy_sequential() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
 IF TG_OP='DELETE' THEN RAISE EXCEPTION 'retained risk policy'; END IF;
 IF (NEW.tenant_id,NEW.risk_policy_id,NEW.authorization_policy_id,NEW.authorization_policy_version,NEW.authority_namespace,NEW.digest_key_reference,NEW.digest_key_generation)
    IS DISTINCT FROM (OLD.tenant_id,OLD.risk_policy_id,OLD.authorization_policy_id,OLD.authorization_policy_version,OLD.authority_namespace,OLD.digest_key_reference,OLD.digest_key_generation)
    OR OLD.revision=18446744073709551615 OR NEW.revision<>OLD.revision+1
    OR OLD.generation=18446744073709551615 OR NEW.generation<>OLD.generation+1
    OR OLD.policy_version=18446744073709551615 OR NEW.policy_version<>OLD.policy_version+1
    OR NEW.settings_digest=OLD.settings_digest THEN
  RAISE EXCEPTION 'invalid risk policy transition';
 END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER risk_policy_sequential BEFORE UPDATE OR DELETE ON @schema@.risk_policies
 FOR EACH ROW EXECUTE FUNCTION @schema@.risk_policy_sequential();
CREATE FUNCTION @schema@.risk_policy_effect_immutable() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
 RAISE EXCEPTION 'retained risk policy effect';
END $$;
CREATE TRIGGER risk_policy_effect_immutable BEFORE UPDATE OR DELETE ON @schema@.risk_policy_changes
 FOR EACH ROW EXECUTE FUNCTION @schema@.risk_policy_effect_immutable();`
