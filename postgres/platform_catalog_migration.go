package postgres

import (
	"context"
	"math"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// PlatformCatalogMigrationSource appends the platform authority catalog: the
// deployment-wide current revision, its append-only immutable policy version
// history, current statements and roles, their append-only version history
// and the role-to-statement binding. It adds new empty tables only. Install it
// before selecting PlatformCatalog.
type PlatformCatalogMigrationSource struct {
	Base    migrations.Source
	Version migrations.Version
}

func (s PlatformCatalogMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	invalid := identity.InvalidInputError{Field: "platform_catalog_migration"}
	if ctx == nil || nilStatusSource(s.Base) || s.Version == 0 || s.Version > migrations.Version(math.MaxInt64) {
		return nil, invalid
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	history, err := s.Base.Load(ctx)
	if err != nil {
		return nil, err
	}
	if len(history) == 0 {
		return nil, invalid
	}
	for _, m := range history {
		if m.Version() >= s.Version {
			return nil, invalid
		}
	}
	m, err := migrations.NewMigration(s.Version, "identity_platform_catalog", migrations.TransactionModeDefault, platformCatalogSQL, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	return append(append([]migrations.Migration(nil), history...), m), nil
}

// History tables reject UPDATE, DELETE and TRUNCATE: a policy version and
// every item version, once committed, never change. Statement bodies are the
// exact canonical bytes (bytea, not jsonb, which would rewrite them), so the
// digest can be recomputed from storage. Current tables hold one row per live
// item; a removed item leaves only its tombstoned history. Any write to a
// current table must, in the same transaction, record the platform_policy_versions
// row for the authorities row's current policy version; a deferred constraint
// trigger enforces it, so a no-op authorities update does not pass. The check
// compares that row's xmin with the transaction's xid (the xid8 to xid cast
// keeps the low 32 bits, as xmin does), so revision writers must run at top
// level, not inside a savepoint, whose rows carry a subtransaction xid.
//
// These triggers bind every role that cannot disable them. The table owner and a
// superuser can disable triggers, and a session with session_replication_role
// set to replica skips them, so the real guard is a separate runtime role that
// is neither owner, superuser nor replication. The REVOKE FROM PUBLIC below only
// removes default grants; it protects nothing against a role granted these
// privileges explicitly.
const platformCatalogSQL = `SET LOCAL lock_timeout='5s';
CREATE TABLE identity.platform_authorities(
 global_authority_id text COLLATE "C" PRIMARY KEY CHECK(octet_length(global_authority_id) BETWEEN 1 AND 128),
 policy_version bigint NOT NULL CHECK(policy_version>0),
 catalog_digest bytea NOT NULL CHECK(octet_length(catalog_digest)=32),
 statement_count integer NOT NULL CHECK(statement_count>=0),
 role_count integer NOT NULL CHECK(role_count>=0),
 updated_at timestamptz NOT NULL
);
CREATE TABLE identity.platform_policy_versions(
 global_authority_id text COLLATE "C" NOT NULL REFERENCES identity.platform_authorities(global_authority_id),
 policy_version bigint NOT NULL CHECK(policy_version>0),
 catalog_digest bytea NOT NULL CHECK(octet_length(catalog_digest)=32),
 statement_count integer NOT NULL CHECK(statement_count>=0),
 role_count integer NOT NULL CHECK(role_count>=0),
 command_id text COLLATE "C" NOT NULL CHECK(command_id ~ '^[A-Za-z0-9_-]{21}[AQgw]$' AND command_id<>'AAAAAAAAAAAAAAAAAAAAAA'),
 committed_at timestamptz NOT NULL,
 PRIMARY KEY(global_authority_id,policy_version)
);
CREATE TABLE identity.platform_statements(
 global_authority_id text COLLATE "C" NOT NULL REFERENCES identity.platform_authorities(global_authority_id),
 statement_id text COLLATE "C" NOT NULL CHECK(statement_id ~ '^[A-Za-z0-9_-]{21}[AQgw]$'),
 version bigint NOT NULL CHECK(version>0),
 body bytea NOT NULL CHECK(octet_length(body) BETWEEN 2 AND 65536),
 builtin boolean NOT NULL,
 retiring boolean NOT NULL,
 PRIMARY KEY(global_authority_id,statement_id)
);
CREATE TABLE identity.platform_statement_versions(
 global_authority_id text COLLATE "C" NOT NULL REFERENCES identity.platform_authorities(global_authority_id),
 statement_id text COLLATE "C" NOT NULL CHECK(statement_id ~ '^[A-Za-z0-9_-]{21}[AQgw]$'),
 version bigint NOT NULL CHECK(version>0),
 policy_version bigint NOT NULL CHECK(policy_version>0),
 body bytea CHECK(body IS NULL OR octet_length(body) BETWEEN 2 AND 65536),
 retiring boolean NOT NULL,
 PRIMARY KEY(global_authority_id,statement_id,version),
 FOREIGN KEY(global_authority_id,policy_version) REFERENCES identity.platform_policy_versions(global_authority_id,policy_version)
);
CREATE TABLE identity.platform_roles(
 global_authority_id text COLLATE "C" NOT NULL REFERENCES identity.platform_authorities(global_authority_id),
 role_id text COLLATE "C" NOT NULL CHECK(role_id ~ '^[!-~]{1,128}$'),
 version bigint NOT NULL CHECK(version>0),
 name text NOT NULL CHECK(octet_length(name) BETWEEN 1 AND 128),
 builtin boolean NOT NULL,
 retiring boolean NOT NULL,
 PRIMARY KEY(global_authority_id,role_id)
);
CREATE TABLE identity.platform_role_versions(
 global_authority_id text COLLATE "C" NOT NULL REFERENCES identity.platform_authorities(global_authority_id),
 role_id text COLLATE "C" NOT NULL CHECK(role_id ~ '^[!-~]{1,128}$'),
 version bigint NOT NULL CHECK(version>0),
 policy_version bigint NOT NULL CHECK(policy_version>0),
 name text CHECK(name IS NULL OR octet_length(name) BETWEEN 1 AND 128),
 statement_ids jsonb CHECK(statement_ids IS NULL OR (jsonb_typeof(statement_ids)='array' AND jsonb_array_length(statement_ids)<=256)),
 retiring boolean NOT NULL,
 CHECK((name IS NULL)=(statement_ids IS NULL)),
 PRIMARY KEY(global_authority_id,role_id,version),
 FOREIGN KEY(global_authority_id,policy_version) REFERENCES identity.platform_policy_versions(global_authority_id,policy_version)
);
CREATE TABLE identity.platform_role_statements(
 global_authority_id text COLLATE "C" NOT NULL,
 role_id text COLLATE "C" NOT NULL,
 statement_id text COLLATE "C" NOT NULL,
 PRIMARY KEY(global_authority_id,role_id,statement_id),
 FOREIGN KEY(global_authority_id,role_id) REFERENCES identity.platform_roles(global_authority_id,role_id),
 FOREIGN KEY(global_authority_id,statement_id) REFERENCES identity.platform_statements(global_authority_id,statement_id)
);
CREATE INDEX platform_role_statements_statement ON identity.platform_role_statements(global_authority_id,statement_id);
CREATE FUNCTION identity.platform_catalog_history_immutable() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 RAISE EXCEPTION 'platform catalog history is immutable' USING ERRCODE='insufficient_privilege';
END $$;
CREATE TRIGGER platform_policy_versions_immutable BEFORE UPDATE OR DELETE ON identity.platform_policy_versions FOR EACH ROW EXECUTE FUNCTION identity.platform_catalog_history_immutable();
CREATE TRIGGER platform_statement_versions_immutable BEFORE UPDATE OR DELETE ON identity.platform_statement_versions FOR EACH ROW EXECUTE FUNCTION identity.platform_catalog_history_immutable();
CREATE TRIGGER platform_role_versions_immutable BEFORE UPDATE OR DELETE ON identity.platform_role_versions FOR EACH ROW EXECUTE FUNCTION identity.platform_catalog_history_immutable();
CREATE TRIGGER platform_policy_versions_no_truncate BEFORE TRUNCATE ON identity.platform_policy_versions FOR EACH STATEMENT EXECUTE FUNCTION identity.platform_catalog_history_immutable();
CREATE TRIGGER platform_statement_versions_no_truncate BEFORE TRUNCATE ON identity.platform_statement_versions FOR EACH STATEMENT EXECUTE FUNCTION identity.platform_catalog_history_immutable();
CREATE TRIGGER platform_role_versions_no_truncate BEFORE TRUNCATE ON identity.platform_role_versions FOR EACH STATEMENT EXECUTE FUNCTION identity.platform_catalog_history_immutable();
REVOKE UPDATE, DELETE, TRUNCATE ON identity.platform_policy_versions, identity.platform_statement_versions, identity.platform_role_versions FROM PUBLIC;
CREATE FUNCTION identity.platform_catalog_require_revision() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
 authority text;
BEGIN
 IF TG_OP = 'DELETE' THEN
  authority := OLD.global_authority_id;
 ELSE
  authority := NEW.global_authority_id;
 END IF;
 IF NOT EXISTS (SELECT 1 FROM identity.platform_authorities a JOIN identity.platform_policy_versions v ON v.global_authority_id = a.global_authority_id AND v.policy_version = a.policy_version WHERE a.global_authority_id = authority AND v.xmin = pg_current_xact_id()::xid) THEN
  RAISE EXCEPTION 'platform catalog change without a revision advance' USING ERRCODE='integrity_constraint_violation';
 END IF;
 RETURN NULL;
END $$;
CREATE CONSTRAINT TRIGGER platform_statements_require_revision AFTER INSERT OR UPDATE OR DELETE ON identity.platform_statements DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION identity.platform_catalog_require_revision();
CREATE CONSTRAINT TRIGGER platform_roles_require_revision AFTER INSERT OR UPDATE OR DELETE ON identity.platform_roles DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION identity.platform_catalog_require_revision();
CREATE CONSTRAINT TRIGGER platform_role_statements_require_revision AFTER INSERT OR UPDATE OR DELETE ON identity.platform_role_statements DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION identity.platform_catalog_require_revision();`
