//go:build integration

package reference

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	migrationdb "github.com/faustbrian/go-migrations/v3/postgres"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

// TestRiskClockLeadHistoriesInstallAfterTheirTables applies the shared
// history, the CAPTCHA signup history and both clock-lead histories in
// catalog order to a fresh database. Every swap must find its original CHECK,
// so each replacement is installed and validated and no original remains.
func TestRiskClockLeadHistoriesInstallAfterTheirTables(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	db, _ := clockLeadFreshDatabase(t, ctx)
	stores := StoreSet{state: &storeState{config: VelocityStoreConfiguration{Schema: "risk_store"}}}
	catalog, err := stores.migrationCatalog(ctx)
	if err != nil {
		t.Fatal(err)
	}
	signup, err := passwordSignupCaptchaMigrationCatalog(ctx, catalog, "captcha_store")
	if err != nil {
		t.Fatal(err)
	}
	// Apply only the CAPTCHA schema's own history; the kernel counter
	// preparation it also selects needs the full feature kernel prefix.
	for _, history := range signup {
		if history.namespace == "identity_signup_captcha" {
			catalog = append(catalog, history)
		}
	}
	captcha, err := captchaClockLeadMigrationHistory(ctx, "captcha_store")
	if err != nil {
		t.Fatal(err)
	}
	catalog = append(catalog, captcha)
	applyClockLeadHistories(t, ctx, db, catalog)
	for _, want := range []struct{ schema, table, constraint, original string }{
		{"risk_store", "counter_charges", "counter_charges_prepared_at_lead_check", "CHECK ((isfinite(prepared_at) AND (prepared_at <= observed_at)))"},
		{"risk_store", "velocity_attempts", "velocity_attempts_recorded_at_lead_check", "CHECK ((isfinite(recorded_at) AND (recorded_at >= prepared_at)))"},
		{"risk_store", "issued_evidence", "issued_evidence_lifetime_lead_check", "CHECK (((expires_at > issued_at) AND ((expires_at - issued_at) <= '00:02:00'::interval)))"},
		{"captcha_store", "issued_evidence", "issued_evidence_lifetime_lead_check", "CHECK (((expires_at > issued_at) AND ((expires_at - issued_at) <= '00:02:00'::interval)))"},
		{"captcha_store", "captcha_issued_evidence", "captcha_issued_evidence_lifetime_lead_check", "CHECK (((expires_at > issued_at) AND ((expires_at - issued_at) <= '00:02:00'::interval)))"},
	} {
		var lead, original int
		err := db.QueryRowContext(ctx, `SELECT count(*) FILTER (WHERE c.conname=$2 AND c.convalidated), count(*) FILTER (WHERE pg_catalog.pg_get_constraintdef(c.oid)=$3)
 FROM pg_catalog.pg_constraint c WHERE c.conrelid=pg_catalog.to_regclass($1)`, want.schema+"."+want.table, want.constraint, want.original).Scan(&lead, &original)
		if err != nil || lead != 1 || original != 0 {
			t.Fatal("clock-lead swap not installed after its table", want.schema, want.table, lead, original, err)
		}
	}
}

// clockLeadFreshDatabase creates an owned database on the disposable primary
// and drops it when the test ends.
func clockLeadFreshDatabase(t *testing.T, ctx context.Context) (*sql.DB, string) {
	t.Helper()
	port, err := strconv.Atoi(os.Getenv("IDENTITY_REFERENCE_POSTGRES_PORT"))
	if err != nil || port < 1 || port > 65535 {
		t.Fatal("explicit disposable loopback service port required")
	}
	secret, err := os.ReadFile(os.Getenv("IDENTITY_REFERENCE_PASSWORD_FILE"))
	if err != nil {
		t.Fatal("disposable service password required")
	}
	dsn := "host=127.0.0.1 port=" + strconv.Itoa(port) + " user=postgres password='" + strings.TrimSpace(string(secret)) + "' sslmode=disable"
	admin, err := pgx.Connect(ctx, dsn+" dbname=identity_test")
	if err != nil {
		t.Fatal("cannot connect disposable primary")
	}
	var unique [8]byte
	if _, err := rand.Read(unique[:]); err != nil {
		t.Fatal(err)
	}
	name := "clock_lead_" + hex.EncodeToString(unique[:])
	if _, err := admin.Exec(ctx, "CREATE DATABASE "+pgx.Identifier{name}.Sanitize()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cleanup, stop := context.WithTimeout(context.Background(), 10*time.Second)
		defer stop()
		if _, err := admin.Exec(cleanup, "DROP DATABASE "+pgx.Identifier{name}.Sanitize()+" WITH (FORCE)"); err != nil {
			t.Error("owned database cleanup failed", err)
		}
		_ = admin.Close(cleanup)
	})
	config, err := pgx.ParseConfig(dsn + " dbname=" + name)
	if err != nil {
		t.Fatal(err)
	}
	db := stdlib.OpenDB(*config)
	t.Cleanup(func() { _ = db.Close() })
	return db, dsn + " dbname=" + name
}

func applyClockLeadHistories(t *testing.T, ctx context.Context, db *sql.DB, catalog []migrationHistory) {
	t.Helper()
	for _, history := range catalog {
		backend, err := migrationdb.New(db)
		if err != nil {
			t.Fatal(err)
		}
		if history.namespace != "" {
			if backend, err = backend.ForNamespace(history.namespace); err != nil {
				t.Fatal(err)
			}
		}
		runner, err := migrations.NewRunner(fixedMigrationSource(history.history), backend)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := runner.Up(ctx); err != nil {
			t.Fatal("apply history", history.namespace, err)
		}
	}
}

// TestMFAClockLeadInstallsAfterTheRecordHistories applies the password, TOTP,
// recovery and OTP MFA catalog in order to a fresh database. The clock lead
// replaces record binding v9, the readiness check accepts the result, and a
// replaced clock-lead check is reported as replaced.
func TestMFAClockLeadInstallsAfterTheRecordHistories(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	db, dsn := clockLeadFreshDatabase(t, ctx)
	releaseCreatedAuditRoles(t, ctx, db)
	catalog, err := mfaClockLeadFixture().migrationCatalog(ctx)
	if err != nil {
		t.Fatal(err)
	}
	applyClockLeadHistories(t, ctx, db, catalog)
	var lead, guard, v9 int
	err = db.QueryRowContext(ctx, `SELECT count(*) FILTER (WHERE c.conname='session_record_binding_clock_lead_v1' AND c.convalidated), count(*) FILTER (WHERE c.conname='session_record_binding_clock_lead_guard_v1'), count(*) FILTER (WHERE c.conname='session_record_binding_v9')
 FROM pg_catalog.pg_constraint c WHERE c.conrelid=pg_catalog.to_regclass('session_store.sessions')`).Scan(&lead, &guard, &v9)
	if err != nil || lead != 1 || guard != 1 || v9 != 0 {
		t.Fatal("MFA clock lead not installed after the record histories", lead, guard, v9, err)
	}
	pool, err := database.Connect(ctx, database.Config{DSN: dsn, MaxConns: 2})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cleanup, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		_ = pool.Close(cleanup)
	})
	state := &storeState{pool: pool}
	if reason, ok := requireMFAClockLeadSessionSchema(ctx, state, catalog); !ok {
		t.Fatal("readiness refused the installed MFA clock lead", reason)
	}
	// The applied clock lead stays in the catalog from its installed CHECK
	// even when the current selection would not choose it.
	installed := StoreSet{state: &storeState{config: VelocityStoreConfiguration{Schema: "risk_store"}, pool: pool}}
	kept, err := installed.mfaClockLeadMigrationCatalog(ctx, nil)
	if err != nil || mfaClockLeadCatalogSchema(kept) != "session_store" {
		t.Fatal("applied MFA clock lead dropped from the catalog", err)
	}
	// Enabling passkey MFA after the clock lead is refused before any SQL
	// runs, and the session schema is unchanged.
	snapshot := func() string {
		var defs string
		if err := db.QueryRowContext(ctx, `SELECT coalesce(string_agg(c.conname||'='||pg_catalog.pg_get_constraintdef(c.oid),';' ORDER BY c.conname),'') FROM pg_catalog.pg_constraint c WHERE c.conrelid=pg_catalog.to_regclass('session_store.sessions')`).Scan(&defs); err != nil {
			t.Fatal(err)
		}
		return defs
	}
	before := snapshot()
	passkey, err := (sessionpg.PasskeyMFAMigrationSource{Schema: "session_store", Version: 1, PreviousConstraint: "session_record_binding_v9"}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	enabled := append(slices.Clone(catalog[:len(catalog)-1]), migrationHistory{namespace: "identity_passkey_mfa_session", history: passkey, owners: map[migrations.Version]ModuleID{1: "identity/session/postgres"},
		guards: []migrationGuard{{version: 1, schema: "session_store", constraints: []string{"sessions.session_record_binding_passkey_mfa_v1", "sessions.session_credential_continuation_passkey_mfa_v1"}}}})
	var invalid identity.InvalidInputError
	if _, err := installed.mfaClockLeadMigrationCatalog(ctx, enabled); !errors.As(err, &invalid) || invalid.Field != "reference_mfa_clock_lead_frozen" {
		t.Fatal("passkey MFA enabled after the clock lead was not refused", err)
	}
	if _, err := installed.mfaClockLeadMigrationCatalog(ctx, catalog[:len(catalog)-1]); err != nil {
		t.Fatal("unchanged applied lineage refused", err)
	}
	if snapshot() != before {
		t.Fatal("refused selection changed the session schema")
	}
	if _, err := db.ExecContext(ctx, `ALTER TABLE session_store.sessions DROP CONSTRAINT session_record_binding_clock_lead_guard_v1`); err != nil {
		t.Fatal(err)
	}
	if reason, ok := requireMFAClockLeadSessionSchema(ctx, state, catalog); ok || reason != "schema_incompatible" {
		t.Fatal("readiness admitted a clock-lead schema missing its guard", reason)
	}
}

// releaseCreatedAuditRoles drops the cluster-wide audit roles when this test's
// catalog install creates them. They outlive the test's database, and a later
// test's fresh audit install refuses to plan while they exist. Roles that
// existed before are left to their owner.
func releaseCreatedAuditRoles(t *testing.T, ctx context.Context, db *sql.DB) {
	t.Helper()
	var existing int
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM pg_catalog.pg_roles WHERE rolname IN ('audit_writer','audit_reader','audit_retention')`).Scan(&existing); err != nil {
		t.Fatal(err)
	}
	if existing != 0 {
		return
	}
	t.Cleanup(func() {
		cleanup, stop := context.WithTimeout(context.Background(), 10*time.Second)
		defer stop()
		var created int
		if err := db.QueryRowContext(cleanup, `SELECT count(*) FROM pg_catalog.pg_roles WHERE rolname IN ('audit_writer','audit_reader','audit_retention')`).Scan(&created); err != nil {
			t.Error("read created audit roles", err)
			return
		}
		if created == 0 {
			return
		}
		if _, err := db.ExecContext(cleanup, "DROP OWNED BY audit_writer,audit_reader,audit_retention; DROP ROLE audit_writer,audit_reader,audit_retention"); err != nil {
			t.Error("release created audit roles", err)
		}
	})
}
