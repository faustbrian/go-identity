//go:build integration

package postgres

import (
	"context"
	"errors"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/jackc/pgx/v5"
)

// vetRiskDatabase proves, before an owned test database is dropped, that every
// schema the risk migrations installed in it is within the vetted allowlist
// and binds nothing to the global authority. Every profile the suite installs
// is checked this way. With IDENTITY_RISK_VETTING_DUMP set it records the
// installed shape instead, for reviewing allowlist additions, and fails so a
// dump run can never pass as a vetted one.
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
		if err := rows.Scan(&s); err != nil {
			rows.Close()
			t.Error("risk schema enumeration scan", err)
			return
		}
		schemas = append(schemas, s)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		t.Error("risk schema enumeration", err)
		return
	}
	if len(schemas) == 0 {
		t.Error("risk schema vetting found no installed risk schema")
		return
	}
	var columns int
	if err := conn.QueryRow(ctx, `SELECT count(*) FROM pg_catalog.pg_attribute a JOIN pg_catalog.pg_class c ON c.oid=a.attrelid JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname=ANY($1) AND c.relkind IN ('r','p') AND a.attnum>0 AND NOT a.attisdropped`, schemas).Scan(&columns); err != nil || columns == 0 {
		t.Error("risk schema vetting found no installed column", err)
		return
	}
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
			for _, q := range []string{
				`SELECT 'proc', p.proname, md5(p.prosrc) FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname=$1`,
				`SELECT 'trigger', c.relname, t.tgname FROM pg_catalog.pg_trigger t JOIN pg_catalog.pg_class c ON c.oid=t.tgrelid JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname=$1 AND NOT t.tgisinternal`,
				`SELECT 'relkind', c.relname, c.relkind::text FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname=$1 AND c.relkind IN ('v','m','f')`,
			} {
				rows, err := conn.Query(ctx, q, schema)
				if err != nil {
					continue
				}
				f, ferr := os.OpenFile(dump, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
				for rows.Next() {
					var kind, a, b string
					if rows.Scan(&kind, &a, &b) == nil && ferr == nil {
						_, _ = f.WriteString(t.Name() + "\t" + schema + "\t#" + kind + "\t" + a + "\t" + b + "\n")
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
	if dump != "" {
		t.Error("risk schema dump mode recorded the installed shape; vetting was not enforced")
	}
}

// Objects that test fixtures create beside the risk schema; never production.
var testOnlyRiskTables = []string{"captcha_protected_fixture", "test_replay_events"}
var testOnlyRiskViolations = []string{
	"function fail_velocity_seal", "function hold_velocity_writer",
	"trigger velocity_attempts.fail_velocity_seal", "trigger velocity_attempts.hold_velocity_insert", "trigger velocity_attempts.hold_velocity_update",
}

func testOnlyRiskTable(violation string) bool {
	for _, table := range testOnlyRiskTables {
		if violation == "table "+table || strings.HasPrefix(violation, "column "+table+".") {
			return true
		}
	}
	return slices.Contains(testOnlyRiskViolations, violation)
}

// Each violation the proof reports is produced by exactly the drift it names,
// and a schema matching its vetted shape reports nothing.
func TestRiskSchemaViolationsNameEachDrift(t *testing.T) {
	f := newGlobalCascadeFixture(t, identity.GlobalAuthorityCompromise)
	ctx, db := f.ctx, f.config.Pool.Raw()
	const schema = "vet_oracle"
	reset := func() riskSchemaVetting {
		t.Helper()
		if _, err := db.Exec(ctx, `DROP SCHEMA IF EXISTS vet_oracle CASCADE; DROP FUNCTION IF EXISTS public.vet_oracle_tf(); CREATE SCHEMA vet_oracle;
CREATE TABLE vet_oracle.t(id integer PRIMARY KEY);
CREATE FUNCTION vet_oracle.f() RETURNS trigger LANGUAGE plpgsql AS $$BEGIN RETURN NEW; END$$;
CREATE TRIGGER tr BEFORE INSERT ON vet_oracle.t FOR EACH ROW EXECUTE FUNCTION vet_oracle.f();`); err != nil {
			t.Fatal(err)
		}
		var body string
		if err := db.QueryRow(ctx, `SELECT md5(prosrc) FROM pg_catalog.pg_proc WHERE proname='f' AND pronamespace='vet_oracle'::regnamespace`).Scan(&body); err != nil {
			t.Fatal(err)
		}
		return riskSchemaVetting{Tables: map[string]map[string]string{"t": {"id": "integer"}}, Functions: map[string][]string{"f": {body}}, Triggers: map[string]map[string]string{"t": {"tr": "f"}}}
	}
	check := func(name, drift string, want ...string) {
		t.Helper()
		vetted := reset()
		if drift != "" {
			if _, err := db.Exec(ctx, drift); err != nil {
				t.Fatal(name, err)
			}
		}
		got, err := riskSchemaViolationsAgainst(ctx, db, schema, vetted)
		if err != nil {
			t.Fatal(name, err)
		}
		slices.Sort(want)
		if !slices.Equal(got, want) {
			t.Fatalf("drift %s reported %q, want exactly %q", name, got, want)
		}
	}
	check("clean", "")
	check("unlisted table", `CREATE TABLE vet_oracle.u(id integer)`, "table u")
	check("unlisted column", `ALTER TABLE vet_oracle.t ADD COLUMN x integer`, "column t.x integer")
	check("changed type", `ALTER TABLE vet_oracle.t ALTER COLUMN id TYPE bigint`, "type t.id bigint want integer")
	check("global foreign key", `ALTER TABLE vet_oracle.t ADD COLUMN g identity.directory_id REFERENCES identity.global_authorities(authority_id)`,
		"column t.g identity.directory_id", "foreign key into the global authority", "dependency on the global authority")
	check("global version type", `ALTER TABLE vet_oracle.t ADD COLUMN v identity.version`,
		"column t.v identity.version", "column of the global authority version type", "dependency on the global authority")
	check("global dependency only", `ALTER TABLE vet_oracle.t ADD CONSTRAINT k CHECK ((id::numeric)::identity.version IS NOT NULL)`,
		"dependency on the global authority")
	check("unlisted function", `CREATE FUNCTION vet_oracle.g() RETURNS integer LANGUAGE sql AS 'SELECT 1'`, "function g")
	check("unlisted trigger function", `CREATE FUNCTION vet_oracle.tg() RETURNS trigger LANGUAGE plpgsql AS $$BEGIN RETURN NEW; END$$`, "function tg")
	check("changed function body", `CREATE OR REPLACE FUNCTION vet_oracle.f() RETURNS trigger LANGUAGE plpgsql AS $$BEGIN NEW.id := 1; RETURN NEW; END$$`, "function body f")
	check("unlisted trigger", `CREATE TRIGGER tr2 BEFORE UPDATE ON vet_oracle.t FOR EACH ROW EXECUTE FUNCTION vet_oracle.f()`, "trigger t.tr2")
	check("view", `CREATE VIEW vet_oracle.v AS SELECT 1 AS one`, "view, materialized view or foreign table")
	check("trigger runs another function", `CREATE FUNCTION vet_oracle.f2() RETURNS trigger LANGUAGE plpgsql AS $$BEGIN RETURN NEW; END$$;
CREATE OR REPLACE TRIGGER tr BEFORE INSERT ON vet_oracle.t FOR EACH ROW EXECUTE FUNCTION vet_oracle.f2()`, "function f2", "trigger function t.tr")
	check("trigger runs a function outside the schema", `CREATE FUNCTION public.vet_oracle_tf() RETURNS trigger LANGUAGE plpgsql AS $$BEGIN RETURN NEW; END$$;
CREATE OR REPLACE TRIGGER tr BEFORE INSERT ON vet_oracle.t FOR EACH ROW EXECUTE FUNCTION public.vet_oracle_tf()`, "trigger function t.tr")
	check("row security policy", `CREATE POLICY p ON vet_oracle.t USING (true)`, "row security policy")
	check("policy bound to the global authority", `CREATE POLICY p ON vet_oracle.t USING ((id::numeric)::identity.version IS NOT NULL)`,
		"row security policy", "dependency on the global authority")
	// Cancellation is preserved rather than redacted.
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := riskSchemaViolationsAgainst(cancelled, db, schema, reset()); !errors.Is(err, context.Canceled) {
		t.Fatal("cancellation lost", err)
	}
	if _, err := db.Exec(ctx, `DROP SCHEMA vet_oracle CASCADE; DROP FUNCTION IF EXISTS public.vet_oracle_tf()`); err != nil {
		t.Fatal(err)
	}
}

// Function bodies that name their own schema vet in any schema: the CAPTCHA
// configuration successor installed under another name reports nothing.
func TestRiskSchemaVettingIsIndependentOfTheSchemaName(t *testing.T) {
	f := newGlobalCascadeFixture(t, identity.GlobalAuthorityCompromise)
	ctx, db := f.ctx, f.config.Pool.Raw()
	const schema = "captcha_alt"
	for _, source := range []migrations.Source{
		MigrationSource{Schema: schema, Version: 20}, CaptchaMigrationSource{Schema: schema, Version: 40},
		CaptchaScopeMigrationSource{Schema: schema, Version: 41}, CaptchaUseMigrationSource{Schema: schema, Version: 42},
		CaptchaSiteAuthorityMigrationSource{Schema: schema, Version: 50}, CaptchaSiteConfigurationMigrationSource{Schema: schema, Version: 51},
		CaptchaSiteSecretMigrationSource{Schema: schema, Version: 52},
		CaptchaSiteConfigurationSuccessorMigrationSource{Schema: schema, Version: 53, ValidationVersion: 54},
	} {
		history, err := source.Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range history {
			if _, err := db.Exec(ctx, m.UpSQL()); err != nil {
				t.Fatal("install", m.Name(), err)
			}
		}
	}
	got, err := riskSchemaViolations(ctx, db, schema)
	if err != nil || len(got) != 0 {
		t.Fatalf("CAPTCHA successor in schema %s reported %q: %v", schema, got, err)
	}
	if _, err := db.Exec(ctx, `DROP SCHEMA captcha_alt CASCADE`); err != nil {
		t.Fatal(err)
	}
}
