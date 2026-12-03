//go:build integration

package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	migrationdb "github.com/faustbrian/go-migrations/v3/postgres"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

func lastLoginMethodErasureRunner(t *testing.T, ctx context.Context, pool *database.Pool) func(...migrations.Source) error {
	t.Helper()
	db := stdlib.OpenDB(*pool.Raw().Config().ConnConfig)
	t.Cleanup(func() {
		if err := db.Close(); err != nil {
			t.Error(err)
		}
	})
	backend, err := migrationdb.New(db)
	if err != nil {
		t.Fatal(err)
	}
	return func(sources ...migrations.Source) error {
		var history fixtureSource
		for _, source := range sources {
			steps, err := source.Load(ctx)
			if err != nil {
				return err
			}
			history = append(history, steps...)
		}
		runner, err := migrations.NewRunner(history, backend)
		if err != nil {
			return err
		}
		_, err = runner.Up(ctx)
		return err
	}
}

func TestLastLoginMethodErasureTerminalTransitionsAndRollback(t *testing.T) {
	ctx, pool, _ := anonymousSessionDatabase(t)
	apply := lastLoginMethodErasureRunner(t, ctx, pool)
	predecessor := LastLoginMethodMigrationSource{Schema: "session_store", Version: 160, ValidationVersion: 161}
	if err := apply(predecessor); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version)
 VALUES('erasure-tenant','delete-user','active',1),('erasure-tenant','anonymize-user','active',1),
 ('other-tenant','delete-user','active',1),('erasure-tenant','other-user','active',1);
 INSERT INTO session_store.last_login_methods(tenant_id,user_id,namespace,notice_version,consented_at,method,observed_at,expires_at)
 SELECT tenant_id,user_id,'display','notice-v1','2026-01-01T10:00:00.000000000Z',
 'password','2026-01-01T11:00:00.000000000Z','2026-01-02T11:00:00.000000000Z' FROM identity.users;
 INSERT INTO session_store.last_login_methods(tenant_id,user_id,namespace,notice_version,consented_at)
 SELECT tenant_id,user_id,'another-namespace','notice-v2','2026-01-01T10:00:00.000000000Z' FROM identity.users`); err != nil {
		t.Fatal(err)
	}
	snapshot := func() string {
		t.Helper()
		var data string
		if err := pool.Raw().QueryRow(ctx, `SELECT jsonb_agg(to_jsonb(m) ORDER BY tenant_id,user_id,namespace)::text FROM session_store.last_login_methods m`).Scan(&data); err != nil {
			t.Fatal(err)
		}
		return data
	}
	before := snapshot()
	source := LastLoginMethodErasureMigrationSource{Schema: "session_store", Version: 162}
	if err := apply(predecessor, source); err != nil {
		t.Fatal("install optional terminal erasure", err)
	}
	if err := apply(predecessor, source); err != nil {
		t.Fatal("replay immutable erasure history", err)
	}
	if got := snapshot(); got != before {
		t.Fatal("installing or replaying erasure changed existing consent or observations")
	}
	for _, status := range []string{"active", "suspended", "banned", "active"} {
		if _, err := pool.Raw().Exec(ctx, `UPDATE identity.users SET status=$1 WHERE tenant_id='erasure-tenant' AND user_id='delete-user'`, status); err != nil {
			t.Fatal(err)
		}
	}
	if got := snapshot(); got != before {
		t.Fatal("nonterminal transitions erased last-method state")
	}
	count := func(user string) int {
		t.Helper()
		var n int
		if err := pool.Raw().QueryRow(ctx, `SELECT count(*) FROM session_store.last_login_methods WHERE tenant_id='erasure-tenant' AND user_id=$1`, user).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	// This is the kernel disposal's terminal UPDATE boundary, not a proof of
	// the higher-level anonymous disposal authorization/Work journey.
	const terminalUpdate = `UPDATE identity.users
 SET status=$3,version=version+1,authority_version=authority_version+1,
 identifier_version=identifier_version+1,credential_version=credential_version+1
 WHERE tenant_id=$1 AND user_id=$2 AND status='active' AND version=1`
	tx, err := pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	if tag, err := tx.Exec(ctx, terminalUpdate, "erasure-tenant", "delete-user", "deleted"); err != nil || tag.RowsAffected() != 1 {
		t.Fatal("stage terminal deletion", err)
	}
	var staged int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM session_store.last_login_methods WHERE tenant_id='erasure-tenant' AND user_id='delete-user'`).Scan(&staged); err != nil || staged != 0 {
		t.Fatal("terminal UPDATE retained consent/observation inside its transaction", staged, err)
	}
	if err := tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	if got := snapshot(); got != before || count("delete-user") != 2 {
		t.Fatal("rolling back terminal UPDATE did not restore all last-method state")
	}
	for _, terminal := range []struct{ user, status string }{{"delete-user", "deleted"}, {"anonymize-user", "anonymized"}} {
		t.Run(terminal.status, func(t *testing.T) {
			if tag, err := pool.Raw().Exec(ctx, terminalUpdate, "erasure-tenant", terminal.user, terminal.status); err != nil || tag.RowsAffected() != 1 {
				t.Fatal("commit terminal tombstone", err)
			}
			if got := count(terminal.user); got != 0 {
				t.Fatal("terminal UPDATE retained a consent or observation namespace", got)
			}
		})
	}
	var retained int
	if err := pool.Raw().QueryRow(ctx, `SELECT count(*) FROM session_store.last_login_methods
 WHERE (tenant_id='other-tenant' AND user_id='delete-user')
 OR (tenant_id='erasure-tenant' AND user_id='other-user')`).Scan(&retained); err != nil || retained != 4 {
		t.Fatal("erasure crossed tenant or user scope", retained, err)
	}
	var terminalUsers int
	if err := pool.Raw().QueryRow(ctx, `SELECT count(*) FROM identity.users WHERE tenant_id='erasure-tenant' AND status IN ('deleted','anonymized')`).Scan(&terminalUsers); err != nil || terminalUsers != 2 {
		t.Fatal("erasure replaced the retained identity tombstones", terminalUsers, err)
	}
}

func TestLastLoginMethodErasureMultipleSessionSchemas(t *testing.T) {
	ctx, pool, _ := anonymousSessionDatabase(t)
	apply := lastLoginMethodErasureRunner(t, ctx, pool)
	sources := []migrations.Source{
		LastLoginMethodMigrationSource{Schema: "session_store", Version: 160, ValidationVersion: 161},
		LastLoginMethodErasureMigrationSource{Schema: "session_store", Version: 162},
		MigrationSource{Schema: "other_session_store", Version: 170},
		LastLoginMethodMigrationSource{Schema: "other_session_store", Version: 171, ValidationVersion: 172},
	}
	for i := range sources {
		if err := apply(sources[:i+1]...); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version)
 VALUES('schema-tenant','first-only','active',1),('schema-tenant','both-selected','active',1)`); err != nil {
		t.Fatal(err)
	}
	for _, schema := range []string{"session_store", "other_session_store"} {
		if _, err := pool.Raw().Exec(ctx, `INSERT INTO `+pgx.Identifier{schema}.Sanitize()+`.last_login_methods(tenant_id,user_id,namespace,notice_version,consented_at)
 SELECT tenant_id,user_id,'display','notice-v1','2026-01-01T10:00:00.000000000Z' FROM identity.users`); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := pool.Raw().Exec(ctx, `UPDATE identity.users SET status='anonymized' WHERE tenant_id='schema-tenant' AND user_id='first-only'`); err != nil {
		t.Fatal(err)
	}
	var selected, unselected int
	if err := pool.Raw().QueryRow(ctx, `SELECT
 (SELECT count(*) FROM session_store.last_login_methods WHERE user_id='first-only'),
 (SELECT count(*) FROM other_session_store.last_login_methods WHERE user_id='first-only')`).Scan(&selected, &unselected); err != nil || selected != 0 || unselected != 1 {
		t.Fatal("a selected schema erased an unselected schema", selected, unselected, err)
	}
	sources = append(sources, LastLoginMethodErasureMigrationSource{Schema: "other_session_store", Version: 173})
	if err := apply(sources...); err != nil {
		t.Fatal("independent schemas collided on the shared identity parent", err)
	}
	if _, err := pool.Raw().Exec(ctx, `UPDATE identity.users SET status='deleted' WHERE tenant_id='schema-tenant' AND user_id='both-selected'`); err != nil {
		t.Fatal(err)
	}
	if err := pool.Raw().QueryRow(ctx, `SELECT
 (SELECT count(*) FROM session_store.last_login_methods WHERE user_id='both-selected'),
 (SELECT count(*) FROM other_session_store.last_login_methods WHERE user_id='both-selected')`).Scan(&selected, &unselected); err != nil || selected != 0 || unselected != 0 {
		t.Fatal("shared identity transition failed to erase both selected schemas", selected, unselected, err)
	}
}

func TestLastLoginMethodErasureRequiresValidatedPredecessor(t *testing.T) {
	ctx, pool, _ := anonymousSessionDatabase(t)
	apply := lastLoginMethodErasureRunner(t, ctx, pool)
	history, err := (LastLoginMethodMigrationSource{Schema: "session_store", Version: 160, ValidationVersion: 161}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := apply(fixtureSource(history[:1])); err != nil {
		t.Fatal(err)
	}
	source := LastLoginMethodErasureMigrationSource{Schema: "session_store", Version: 162}
	if err := apply(fixtureSource(history[:1]), source); err == nil {
		t.Fatal("erasure accepted the unvalidated optional tracking predecessor")
	}
	var installed int
	if err := pool.Raw().QueryRow(ctx, `SELECT count(*) FROM pg_catalog.pg_trigger WHERE tgrelid='identity.users'::regclass AND NOT tgisinternal`).Scan(&installed); err != nil || installed != 0 {
		t.Fatal("failed erasure migration retained a trigger", installed, err)
	}
	if err := apply(fixtureSource(history)); err != nil {
		t.Fatal(err)
	}
	if err := apply(fixtureSource(history), source); err != nil {
		t.Fatal("validated optional tracking predecessor was rejected", err)
	}
	var elevated bool
	var settings []string
	if err := pool.Raw().QueryRow(ctx, `SELECT prosecdef,proconfig FROM pg_catalog.pg_proc
 WHERE oid='session_store.erase_last_login_methods_on_terminal_status()'::regprocedure`).Scan(&elevated, &settings); err != nil || elevated || len(settings) != 1 || settings[0] != "search_path=pg_catalog, pg_temp" {
		t.Fatal("erasure did not retain invoker privileges and a fixed safe search path", elevated, settings, err)
	}
}

func TestLastLoginMethodErasureUnselectedHasNoOptionalDependency(t *testing.T) {
	ctx, pool, _ := anonymousSessionDatabase(t)
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version)
 VALUES('unselected-tenant','unselected-user','active',1);
 UPDATE identity.users SET status='deleted' WHERE tenant_id='unselected-tenant' AND user_id='unselected-user'`); err != nil {
		t.Fatal("unselected erasure introduced an optional table or privilege dependency", err)
	}
	var absent bool
	if err := pool.Raw().QueryRow(ctx, `SELECT to_regclass('session_store.last_login_methods') IS NULL`).Scan(&absent); err != nil || !absent {
		t.Fatal("unselected deployment installed tracking storage", absent, err)
	}
}

func TestLastLoginMethodErasureSourceValidation(t *testing.T) {
	for _, source := range []LastLoginMethodErasureMigrationSource{
		{}, {Schema: "session_store"}, {Schema: "identity", Version: 162},
		{Schema: "public", Version: 162}, {Schema: "pg_internal", Version: 162},
		{Schema: "session_store", Version: migrations.Version(math.MaxInt64) + 1},
	} {
		var invalid identity.InvalidInputError
		if history, err := source.Load(t.Context()); !errors.As(err, &invalid) || len(history) != 0 {
			t.Fatal("invalid erasure allocation or schema accepted", source, err)
		}
	}
	source := LastLoginMethodErasureMigrationSource{Schema: "session_store", Version: 162}
	var invalid identity.InvalidInputError
	if history, err := source.Load(nil); !errors.As(err, &invalid) || len(history) != 0 {
		t.Fatal("nil context accepted", err)
	}
	ctx, stop := context.WithCancel(t.Context())
	stop()
	if history, err := source.Load(ctx); !errors.Is(err, context.Canceled) || len(history) != 0 {
		t.Fatal("cancelled erasure allocation accepted", err)
	}
}

func TestLastLoginMethodErasureScopedDeletePlan(t *testing.T) {
	ctx, pool, _ := anonymousSessionDatabase(t)
	apply := lastLoginMethodErasureRunner(t, ctx, pool)
	sources := []migrations.Source{
		LastLoginMethodMigrationSource{Schema: "session_store", Version: 160, ValidationVersion: 161},
		LastLoginMethodErasureMigrationSource{Schema: "session_store", Version: 162},
	}
	for i := range sources {
		if err := apply(sources[:i+1]...); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := pool.Raw().Exec(ctx, `WITH subjects AS (
 SELECT CASE WHEN g<=11800 THEN 'plan-dense' ELSE 'plan-sparse' END tenant,'plan-user-'||g::text subject
 FROM generate_series(1,12000) g
), parents AS (
 INSERT INTO identity.users(tenant_id,user_id,status,version)
 SELECT tenant,subject,'active',1 FROM subjects RETURNING tenant_id,user_id
)
 INSERT INTO session_store.last_login_methods(tenant_id,user_id,namespace,notice_version,consented_at)
 SELECT tenant_id,user_id,namespace,'notice-v1','2026-01-01T10:00:00.000000000Z'
 FROM parents CROSS JOIN (VALUES('display'),('another-namespace'),('third-namespace')) AS namespaces(namespace)
 WHERE right(user_id,1) NOT IN ('0','5');
 ANALYZE session_store.last_login_methods`); err != nil {
		t.Fatal(err)
	}
	// Measure the installed function's actual DELETE, replacing only the typed
	// trigger NEW fields with identically typed parameters for EXPLAIN.
	var body, version string
	if err := pool.Raw().QueryRow(ctx, `SELECT prosrc FROM pg_catalog.pg_proc WHERE oid='session_store.erase_last_login_methods_on_terminal_status()'::regprocedure`).Scan(&body); err != nil {
		t.Fatal(err)
	}
	_, afterDelete, found := strings.Cut(body, "DELETE FROM")
	statement, _, terminated := strings.Cut(afterDelete, ";")
	if !found || !terminated {
		t.Fatal("cannot measure the installed scoped erasure DELETE")
	}
	query := "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) DELETE FROM" + strings.NewReplacer("NEW.tenant_id", "$1::identity.directory_id", "NEW.user_id", "$2::identity.directory_id").Replace(statement)
	if err := pool.Raw().QueryRow(ctx, `SHOW server_version`).Scan(&version); err != nil {
		t.Fatal(err)
	}
	t.Logf("PostgreSQL=%s; synthetic rows=28800, users=12000 (dense tenant=11800); primary key=(tenant_id,user_id,namespace); NEW fields=identity.directory_id, target fields=session_store.scope_id (text COLLATE C); no predecessor DELETE", version)
	for _, tc := range []struct {
		name, tenant, user string
		rows               float64
	}{
		{"dense", "plan-dense", "plan-user-1", 3},
		{"sparse", "plan-sparse", "plan-user-11901", 3},
		{"absent", "plan-dense", "plan-user-5", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var slowest time.Duration
			var maximumServer, blocks float64
			for range 3 {
				tx, err := pool.Raw().Begin(ctx)
				if err != nil {
					t.Fatal(err)
				}
				bounded, stop := context.WithTimeout(ctx, 2*time.Second)
				started := time.Now()
				var raw []byte
				err = tx.QueryRow(bounded, query, tc.tenant, tc.user).Scan(&raw)
				slowest = max(slowest, time.Since(started))
				stop()
				if rollbackErr := tx.Rollback(ctx); err != nil || rollbackErr != nil {
					t.Fatal("measure installed erasure statement", err, rollbackErr)
				}
				var plans []struct {
					Plan          adminRevokePairQueryPlan
					ExecutionTime float64 `json:"Execution Time"`
				}
				if err := json.Unmarshal(raw, &plans); err != nil || len(plans) != 1 || len(plans[0].Plan.Plans) != 1 {
					t.Fatal("invalid scoped erasure DELETE plan", err)
				}
				root := plans[0].Plan
				inspectAdminRevokeAllQueryPlan(t, root, "last_login_methods", 3)
				scan := root.Plans[0]
				if scan.Index != "last_login_methods_pkey" || !strings.Contains(scan.IndexCondition, "tenant_id") || !strings.Contains(scan.IndexCondition, "user_id") || scan.ActualRows != tc.rows {
					t.Fatal("erasure did not use the exact tenant/user prefix or deleted the wrong namespaces", scan)
				}
				blocks = max(blocks, root.SharedHitBlocks+root.SharedReadBlocks)
				maximumServer = max(maximumServer, plans[0].ExecutionTime)
			}
			t.Logf("SQL=%s; Go bindings=[%T %T]; samples=3 matched=%g max shared blocks=%g max server=%.3fms max explain round trip=%s; sequential warm-cache isolated fixture, production scale/concurrency unverified", query, tc.tenant, tc.user, tc.rows, blocks, maximumServer, slowest)
		})
	}
}
