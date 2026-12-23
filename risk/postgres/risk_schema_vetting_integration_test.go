//go:build integration

package postgres

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// vetRiskDatabase proves, before an owned test database is dropped, that every
// schema the risk migrations installed in it is within the vetted allowlist
// and binds nothing to the global authority. Every profile the suite installs
// is checked this way. With IDENTITY_RISK_VETTING_DUMP set it records the
// installed columns instead, for reviewing allowlist additions.
func vetRiskDatabase(t *testing.T, name string) {
	t.Helper()
	ctx, stop := context.WithTimeout(context.Background(), 5*time.Second)
	defer stop()
	config, err := pgx.ParseConfig(os.Getenv("IDENTITY_RISK_POSTGRES_TEST_DSN"))
	if err != nil {
		t.Error("risk schema vetting connection", err)
		return
	}
	config.Database = name
	conn, err := pgx.ConnectConfig(ctx, config)
	if err != nil {
		t.Error("risk schema vetting connection", err)
		return
	}
	defer conn.Close(context.Background())
	rows, err := conn.Query(ctx, `SELECT DISTINCT n.nspname FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
 WHERE c.relkind IN ('r','p') AND n.nspname NOT IN ('pg_catalog','information_schema','identity','audit','public','pg_toast') AND n.nspname NOT LIKE 'pg_%'`)
	if err != nil {
		t.Error("risk schema enumeration", err)
		return
	}
	var schemas []string
	for rows.Next() {
		var s string
		if rows.Scan(&s) == nil {
			schemas = append(schemas, s)
		}
	}
	rows.Close()
	dump := os.Getenv("IDENTITY_RISK_VETTING_DUMP")
	for _, schema := range schemas {
		if dump != "" {
			rows, err := conn.Query(ctx, `SELECT c.relname, a.attname, pg_catalog.format_type(a.atttypid, a.atttypmod) FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace JOIN pg_catalog.pg_attribute a ON a.attrelid=c.oid AND a.attnum>0 AND NOT a.attisdropped WHERE n.nspname=$1 AND c.relkind IN ('r','p')`, schema)
			if err == nil {
				f, ferr := os.OpenFile(dump, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
				for rows.Next() {
					var tb, col, typ string
					if rows.Scan(&tb, &col, &typ) == nil && ferr == nil {
						_, _ = f.WriteString(t.Name() + "\t" + schema + "\t" + tb + "\t" + col + "\t" + typ + "\n")
					}
				}
				rows.Close()
				if ferr == nil {
					_ = f.Close()
				}
			}
			continue
		}
		all, err := riskSchemaViolations(ctx, conn, schema)
		if err != nil {
			t.Error("risk schema vetting", schema, err)
			continue
		}
		var violations []string
		for _, v := range all {
			if !testOnlyRiskTable(v) {
				violations = append(violations, v)
			}
		}
		if len(violations) != 0 {
			t.Error("risk schema outside the vetted allowlist", schema, strings.Join(violations, "; "))
		}
	}
}

// Tables that test fixtures create beside the risk schema; never production.
var testOnlyRiskTables = []string{"captcha_protected_fixture", "test_replay_events"}

func testOnlyRiskTable(violation string) bool {
	for _, table := range testOnlyRiskTables {
		if violation == "table "+table || strings.HasPrefix(violation, "column "+table+".") {
			return true
		}
	}
	return false
}
