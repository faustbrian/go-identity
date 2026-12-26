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
	oauthpg "github.com/faustbrian/go-identity/oauth/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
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

// previewClockLeadFixture is a fresh database with the shared history and the
// preview binding step of identity_social_oauth; the earlier OAuth steps need
// the full social account prefix. It returns the catalog the preview
// composition selects offline, a pool on the database, and a reader of the
// preview table's shape CHECK constraints.
func previewClockLeadFixture(t *testing.T, ctx context.Context) (*sql.DB, *database.Pool, *storeState, []migrationHistory, migrationHistory, func() string) {
	t.Helper()
	db, dsn := clockLeadFreshDatabase(t, ctx)
	state := &storeState{
		config:   VelocityStoreConfiguration{Schema: "preview_risk"},
		features: &featureState{socialOAuth: &socialOAuthState{schema: "preview_oauth"}, oauthProxyPreview: &oauthProxyPreviewState{}},
	}
	base, err := (StoreSet{state: &storeState{config: VelocityStoreConfiguration{Schema: "preview_risk"}}}).migrationCatalog(ctx)
	if err != nil {
		t.Fatal(err)
	}
	catalog, err := StoreSet{state: state}.socialOAuthMigrationCatalog(ctx, base[:1])
	if err != nil {
		t.Fatal(err)
	}
	oauth := catalog[slices.IndexFunc(catalog, func(h migrationHistory) bool { return h.namespace == "identity_social_oauth" })]
	binding := slices.IndexFunc(oauth.history, func(step migrations.Migration) bool { return step.Version() == 3 })
	if binding < 0 {
		t.Fatal("preview binding step missing")
	}
	oauth.history = oauth.history[binding : binding+1]
	if _, err := db.ExecContext(ctx, "CREATE SCHEMA preview_oauth"); err != nil {
		t.Fatal(err)
	}
	applyClockLeadHistories(t, ctx, db, []migrationHistory{base[0], oauth})
	pool, err := database.Connect(ctx, database.Config{DSN: dsn, MaxConns: 2})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cleanup, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		_ = pool.Close(cleanup)
	})
	checks := func() string {
		var defs string
		if err := db.QueryRowContext(ctx, `SELECT coalesce(string_agg(c.conname||(CASE WHEN c.convalidated THEN '' ELSE ' NOT VALID' END),';' ORDER BY c.conname),'') FROM pg_catalog.pg_constraint c WHERE c.conrelid=pg_catalog.to_regclass('preview_oauth.proxy_preview_bindings') AND c.contype='c'
 AND (c.conname IN ('proxy_preview_bindings_check2','proxy_preview_bindings_retirement_shape') OR c.conname LIKE '%lead%')`).Scan(&defs); err != nil {
			t.Fatal(err)
		}
		return defs
	}
	if checks() != "proxy_preview_bindings_check2" {
		t.Fatal("preview binding fixture shape", checks())
	}
	return db, pool, state, catalog, oauth, checks
}

func namedHistory(t *testing.T, catalog []migrationHistory, namespace string) migrationHistory {
	t.Helper()
	index := slices.IndexFunc(catalog, func(h migrationHistory) bool { return h.namespace == namespace })
	if index < 0 {
		t.Fatal("history not selected", namespace)
	}
	return catalog[index]
}

// TestProxyPreviewClockLeadThenRetirement installs the clock lead with a
// preview-only selection, then enables preview retirement. The catalog
// selects the lead retirement after the lead, and an out-of-catalog lead
// retirement also accepts the clock-lead check. Both end with the retirement
// shape under the clock-lead name.
func TestProxyPreviewClockLeadThenRetirement(t *testing.T) {
	for _, path := range []string{"catalog", "outside the catalog"} {
		t.Run(path, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
			defer cancel()
			db, pool, state, catalog, _, checks := previewClockLeadFixture(t, ctx)
			applyClockLeadHistories(t, ctx, db, []migrationHistory{namedHistory(t, catalog, proxyPreviewClockLeadHistory)})
			if checks() != "proxy_preview_bindings_clock_lead_shape" {
				t.Fatal("preview-only selection did not install the clock lead", checks())
			}
			if path == "catalog" {
				state.pool = pool
				state.proxyPreviewRetirement = &oauthpg.ProxyRetirementAuthority{}
				base, err := (StoreSet{state: &storeState{config: VelocityStoreConfiguration{Schema: "preview_risk"}}}).migrationCatalog(ctx)
				if err != nil {
					t.Fatal(err)
				}
				retired, err := StoreSet{state: state}.socialOAuthMigrationCatalog(ctx, base[:1])
				if err != nil {
					t.Fatal(err)
				}
				if slices.ContainsFunc(namedHistory(t, retired, "identity_social_oauth").history, func(step migrations.Migration) bool { return step.Version() == 4 }) {
					t.Fatal("plain preview retirement selected after the clock lead")
				}
				applyClockLeadHistories(t, ctx, db, []migrationHistory{namedHistory(t, retired, "identity_social_oauth_preview_lead_retirement")})
			} else {
				steps, err := (oauthpg.ProxyPreviewLeadRetirementMigrationSource{Schema: "preview_oauth", Version: 101}).Load(ctx)
				if err != nil {
					t.Fatal(err)
				}
				for _, step := range steps {
					if _, err := db.ExecContext(ctx, step.UpSQL()); err != nil {
						t.Fatal("out-of-catalog lead retirement", step.Name(), err)
					}
				}
			}
			requirePreviewRetirementWithLead(t, ctx, db, checks)
		})
	}
}

// TestProxyPreviewRetirementThenClockLead installs the plain preview
// retirement first, through the catalog's recorded stages or outside it.
// The catalog keeps the plain stages and no lead retirement. Recorded stages
// are compatible; hand-installed ones are an unmanaged collision while
// retirement is selected. Either way the clock lead swaps the retirement
// shape check.
func TestProxyPreviewRetirementThenClockLead(t *testing.T) {
	for _, path := range []string{"catalog", "outside the catalog"} {
		t.Run(path, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
			defer cancel()
			db, pool, state, _, oauth, checks := previewClockLeadFixture(t, ctx)
			plain, _, err := proxyRetirementMigrationSuffix(ctx, "preview_oauth", kernel.OAuthProxyRetirePreview)
			if err != nil {
				t.Fatal(err)
			}
			if path == "catalog" {
				recorded := oauth
				recorded.history = append(slices.Clone(oauth.history), plain...)
				applyClockLeadHistories(t, ctx, db, []migrationHistory{recorded})
				state.proxyPreviewRetirement = &oauthpg.ProxyRetirementAuthority{}
			} else {
				for _, step := range plain {
					if _, err := db.ExecContext(ctx, step.UpSQL()); err != nil {
						t.Fatal("out-of-catalog plain retirement", step.Name(), err)
					}
				}
			}
			if checks() != "proxy_preview_bindings_retirement_shape" {
				t.Fatal("plain retirement fixture shape", checks())
			}
			state.pool = pool
			base, err := (StoreSet{state: &storeState{config: VelocityStoreConfiguration{Schema: "preview_risk"}}}).migrationCatalog(ctx)
			if err != nil {
				t.Fatal(err)
			}
			selected, err := StoreSet{state: state}.socialOAuthMigrationCatalog(ctx, base[:1])
			if err != nil {
				t.Fatal(err)
			}
			if slices.ContainsFunc(selected, func(h migrationHistory) bool { return h.namespace == "identity_social_oauth_preview_lead_retirement" }) {
				t.Fatal("lead retirement selected over the installed plain retirement")
			}
			if path == "catalog" && !slices.ContainsFunc(namedHistory(t, selected, "identity_social_oauth").history, func(step migrations.Migration) bool { return step.Version() == 4 }) {
				t.Fatal("recorded plain retirement dropped from the catalog")
			}
			if path == "outside the catalog" {
				// Selecting retirement keeps the plain stages, whose objects
				// exist although version 4 is not recorded: Check and Apply's
				// discovery report the hand-installed retirement as incompatible,
				// not a pending step.
				state.proxyPreviewRetirement = &oauthpg.ProxyRetirementAuthority{}
				retired, err := StoreSet{state: state}.socialOAuthMigrationCatalog(ctx, base[:1])
				if err != nil {
					t.Fatal(err)
				}
				if !slices.ContainsFunc(namedHistory(t, retired, "identity_social_oauth").history, func(step migrations.Migration) bool { return step.Version() == 4 }) {
					t.Fatal("hand-installed plain retirement did not keep the plain stages")
				}
				// Check and Apply's discovery mark a history incompatible when a
				// collision guard of an unrecorded selected step finds its
				// objects. Apply that same rule to the plain retirement guard.
				backend, err := migrationdb.New(db)
				if err != nil {
					t.Fatal(err)
				}
				owned, err := backend.ForNamespace("identity_social_oauth")
				if err != nil {
					t.Fatal(err)
				}
				records, err := owned.ReadLedger(ctx)
				if err != nil {
					t.Fatal(err)
				}
				collision := false
				for _, guard := range namedHistory(t, retired, "identity_social_oauth").guards {
					if guard.version != 4 || guard.readinessOnly || slices.ContainsFunc(records, func(r migrations.Record) bool { return r.Version() == guard.version }) {
						continue
					}
					exists, err := guard.exists(ctx, state)
					if err != nil {
						t.Fatal(err)
					}
					collision = collision || exists
				}
				if !collision {
					t.Fatal("hand-installed plain retirement not reported as an unmanaged collision")
				}
				state.proxyPreviewRetirement = nil
			}
			applyClockLeadHistories(t, ctx, db, []migrationHistory{namedHistory(t, selected, proxyPreviewClockLeadHistory)})
			requirePreviewRetirementWithLead(t, ctx, db, checks)
		})
	}
}

// requirePreviewRetirementWithLead requires the single validated clock-lead
// check carrying the retirement shape: a retired row whose retirement trails
// its issue time within the lead is admitted, and one beyond it is refused.
func requirePreviewRetirementWithLead(t *testing.T, ctx context.Context, db *sql.DB, checks func() string) {
	t.Helper()
	if checks() != "proxy_preview_bindings_clock_lead_shape" {
		t.Fatal("preview table does not end with the clock-lead check alone", checks())
	}
	var def string
	if err := db.QueryRowContext(ctx, `SELECT pg_catalog.pg_get_constraintdef(c.oid) FROM pg_catalog.pg_constraint c WHERE c.conrelid=pg_catalog.to_regclass('preview_oauth.proxy_preview_bindings') AND c.conname='proxy_preview_bindings_clock_lead_shape'`).Scan(&def); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(def, "retired_at") || !strings.Contains(def, "settled_at") || !strings.Contains(def, "00:00:05") {
		t.Fatal("clock-lead check does not carry the retirement shape with the lead", def)
	}
}

// TestProxyPreviewExpiryReadinessRequiresTheExpiredBranch installs the clock
// lead, the lead retirement schema and the expired binding state from the
// preview-only catalog. Readiness refuses until the expiry cutover has put
// the expired branch into the clock-lead check, then accepts it; a later
// retirement selection changes nothing.
func TestProxyPreviewExpiryReadinessRequiresTheExpiredBranch(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	db, pool, state, catalog, _, checks := previewClockLeadFixture(t, ctx)
	state.pool = pool
	retirement := namedHistory(t, catalog, "identity_social_oauth_preview_lead_retirement")
	expiry := namedHistory(t, catalog, proxyPreviewExpiryHistory)
	applyClockLeadHistories(t, ctx, db, []migrationHistory{namedHistory(t, catalog, proxyPreviewClockLeadHistory), retirement})
	partial := expiry
	partial.history = expiry.history[:2]
	applyClockLeadHistories(t, ctx, db, []migrationHistory{partial})
	if ready, err := readinessSchemaPresent(ctx, state, []migrationHistory{expiry}); err != nil || ready {
		t.Fatal("readiness accepted the expired state before its cutover", ready, err)
	}
	applyClockLeadHistories(t, ctx, db, []migrationHistory{expiry})
	if checks() != "proxy_preview_bindings_clock_lead_shape" {
		t.Fatal("expiry did not end with the clock-lead check alone", checks())
	}
	if ready, err := readinessSchemaPresent(ctx, state, []migrationHistory{expiry}); err != nil || !ready {
		t.Fatal("readiness refused the installed expired branch", ready, err)
	}
	requirePreviewRetirementWithLead(t, ctx, db, checks)
	steps, err := (oauthpg.ProxyPreviewLeadRetirementMigrationSource{Schema: "preview_oauth", Version: 101}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range steps {
		if _, err := db.ExecContext(ctx, step.UpSQL()); err != nil {
			t.Fatal("a later lead retirement", step.Name(), err)
		}
	}
	if ready, err := readinessSchemaPresent(ctx, state, []migrationHistory{expiry}); err != nil || !ready {
		t.Fatal("a later lead retirement removed the expired branch", ready, err)
	}
}
