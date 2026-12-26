//go:build integration

package magiclinkpostgres

// idempotentAuditRolesSQL reserves the audit roles the audit migrations grant
// to. The roles are cluster-wide and shared by every fixture in a CI shard's
// cluster: creation tolerates an existing role, including one a concurrent
// fixture creates at the same moment, and no fixture drops them,
// because another test may still use roles this one created. They live as
// long as the cluster, which CI throws away; only per-test databases are
// dropped.
const idempotentAuditRolesSQL = `DO $audit_fixture_roles$
DECLARE
    role_name text;
BEGIN
    FOREACH role_name IN ARRAY ARRAY['audit_writer', 'audit_reader', 'audit_retention'] LOOP
        BEGIN
            EXECUTE format('CREATE ROLE %I NOLOGIN', role_name);
        EXCEPTION WHEN duplicate_object OR unique_violation THEN
            NULL;
        END;
    END LOOP;
END
$audit_fixture_roles$`
