//go:build integration

package reference

import (
	"context"
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
)

// A role holding the audit function and table grants but not USAGE on the
// audit schema cannot call into it, so startup must refuse it instead of
// letting every Contribute fail. The qualified privilege lookups already
// raise without USAGE; the explicit schema term keeps that fail-closed
// behaviour stated rather than incidental, and this test pins it.
func TestAuditErasurePrivilegesRequireSchemaUsage(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	_, dsn := clockLeadFreshDatabase(t, ctx)
	conn, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close(context.Background()) })
	tx, err := conn.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	if _, err := tx.Exec(ctx, `CREATE SCHEMA audit;
CREATE TABLE audit.user_anonymize_audit(id int);
CREATE FUNCTION audit.erase_record_free_text(text,text,integer) RETURNS integer LANGUAGE sql AS 'SELECT 0';
CREATE FUNCTION audit.count_retained_admin_reasons(text,text[]) RETURNS integer LANGUAGE sql AS 'SELECT 0';
CREATE ROLE audit_privilege_probe NOLOGIN;
GRANT EXECUTE ON FUNCTION audit.erase_record_free_text(text,text,integer), audit.count_retained_admin_reasons(text,text[]) TO audit_privilege_probe;
GRANT SELECT, INSERT, UPDATE ON audit.user_anonymize_audit TO audit_privilege_probe;
SET LOCAL ROLE audit_privilege_probe`); err != nil {
		t.Fatal(err)
	}
	var unavailable identity.UnavailableError
	if err := requireAuditErasurePrivileges(ctx, tx); !errors.As(err, &unavailable) {
		t.Fatal("startup accepted a role without USAGE on the audit schema", err)
	}
	if _, err := tx.Exec(ctx, `RESET ROLE; GRANT USAGE ON SCHEMA audit TO audit_privilege_probe; SET LOCAL ROLE audit_privilege_probe`); err != nil {
		t.Fatal(err)
	}
	if err := requireAuditErasurePrivileges(ctx, tx); err != nil {
		t.Fatal("startup refused a role with every audit erasure grant", err)
	}
}
