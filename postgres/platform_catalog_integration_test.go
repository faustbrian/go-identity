//go:build integration

package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	authorization "github.com/faustbrian/go-authorization/v5"
	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	migrationdb "github.com/faustbrian/go-migrations/v3/postgres"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

func newPlatformCatalogStore(t *testing.T) (context.Context, *database.Pool) {
	t.Helper()
	ctx, stop := context.WithTimeout(t.Context(), 30*time.Second)
	t.Cleanup(stop)
	dsn, directory := os.Getenv("IDENTITY_POSTGRES_TEST_DSN"), os.Getenv("IDENTITY_POSTGRES_TEST_DATA_DIRECTORY")
	cfg, err := pgx.ParseConfig(dsn)
	if err != nil || dsn == "" || cfg.Host != "127.0.0.1" || cfg.Database != "identity_test" || !filepath.IsAbs(directory) {
		t.Fatal("explicit task-owned loopback cluster required")
	}
	admin, err := pgx.ConnectConfig(ctx, cfg)
	if err != nil {
		t.Fatal("task-owned cluster unavailable")
	}
	t.Cleanup(func() {
		bounded, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = admin.Close(bounded)
	})
	var actual string
	if err := admin.QueryRow(ctx, "SHOW data_directory").Scan(&actual); err != nil || actual != directory {
		t.Fatal("cluster is not the exact owned fixture")
	}
	id, err := identity.NewSubjectID()
	if err != nil {
		t.Fatal(err)
	}
	name := "platform_" + string(id)
	quoted := pgx.Identifier{name}.Sanitize()
	if _, err := admin.Exec(ctx, "CREATE DATABASE "+quoted); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		bounded, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if _, err := admin.Exec(bounded, "DROP DATABASE "+quoted); err != nil {
			t.Error("owned database cleanup failed")
		}
	})
	cfg.Database = name
	sqlDB := stdlib.OpenDB(*cfg)
	t.Cleanup(func() { _ = sqlDB.Close() })
	backend, err := migrationdb.New(sqlDB)
	if err != nil {
		t.Fatal(err)
	}
	runner, err := migrations.NewRunner(PlatformCatalogMigrationSource{Base: MigrationSource{}, Version: 50}, backend)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := runner.Up(ctx); err != nil {
		t.Fatal("platform catalog migration", err)
	}
	pool, err := database.Connect(ctx, database.Config{DSN: dsn, MaxConns: 4, Configure: func(c *database.PoolConfig) error { c.ConnConfig.Database = name; return nil }})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		bounded, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = pool.Close(bounded)
	})
	return ctx, pool
}

// platformWork runs use inside one transaction as a kernel Work bound to a
// fresh command, and commits.
func platformWork(t *testing.T, ctx context.Context, pool *database.Pool, use func(Work) error) error {
	t.Helper()
	tx, err := pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	command, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	bounded, cancel := context.WithTimeout(ctx, 5*time.Second)
	w := Work{state: &workState{tx: tx, ctx: bounded, cancel: cancel, binding: identity.CommandBinding{CommandID: command, TenantID: "control-plane"}, generation: 1}}
	err = use(w)
	cancel()
	if err != nil {
		_ = tx.Rollback(ctx)
		return err
	}
	return tx.Commit(ctx)
}

func newSeededPlatformCatalog(t *testing.T) (context.Context, *database.Pool, *PlatformCatalog) {
	t.Helper()
	ctx, pool := newPlatformCatalogStore(t)
	catalog, err := NewPlatformCatalog(pool, PlatformCatalogConfig{GlobalAuthorityID: "deployment-a", MaximumDuration: 2 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := catalog.CurrentRevision(ctx); !errors.As(err, new(identity.UnavailableError)) {
		t.Fatal("uninitialized catalog reported a revision", err)
	}
	if err := platformWork(t, ctx, pool, func(w Work) error { _, err := catalog.InitializePlatformCatalog(ctx, w); return err }); err != nil {
		t.Fatal("initialize", err)
	}
	return ctx, pool, catalog
}

// advancePlatformRevision bumps the catalog to the next revision in tx, as a
// catalog owner must before writing a current table.
func advancePlatformRevision(t *testing.T, ctx context.Context, tx pgx.Tx, next int64) {
	t.Helper()
	command, _ := identity.NewCommandID()
	if _, err := tx.Exec(ctx, `UPDATE identity.platform_authorities SET policy_version=$1,updated_at=clock_timestamp() WHERE global_authority_id='deployment-a'`, next); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO identity.platform_policy_versions(global_authority_id,policy_version,catalog_digest,statement_count,role_count,command_id,committed_at) SELECT global_authority_id,policy_version,catalog_digest,statement_count,role_count,$1,clock_timestamp() FROM identity.platform_authorities WHERE global_authority_id='deployment-a'`, string(command)); err != nil {
		t.Fatal(err)
	}
}

func TestPlatformCatalogSeedsBuiltinsAndFencesRevisions(t *testing.T) {
	ctx, pool, catalog := newSeededPlatformCatalog(t)
	statements, role, _ := platformBuiltinCatalog()
	want, _ := platformCatalogDigest("deployment-a", 1, statements, []platformCatalogRole{role})
	snapshot, err := catalog.Snapshot(ctx)
	if err != nil || snapshot.PolicyVersion != 1 || snapshot.RoleCount != 1 || snapshot.StatementCount != len(platformBuiltinActions) || snapshot.Digest != want {
		t.Fatal("seeded snapshot", err, snapshot)
	}
	var recorded string
	if err := pool.Raw().QueryRow(ctx, `SELECT command_id FROM identity.platform_policy_versions WHERE policy_version=1`).Scan(&recorded); err != nil || recorded == "" {
		t.Fatal("version 1 did not record the Work command", err)
	}
	if err := platformWork(t, ctx, pool, func(w Work) error { _, err := catalog.InitializePlatformCatalog(ctx, w); return err }); !errors.As(err, new(identity.ConflictError)) {
		t.Fatal("second initialization did not conflict", err)
	}
	builtin := platformBuiltinStatementID("identity.platform.role.create")
	check := func(rev authorization.Revision, roles []authorization.RoleID, ids []authorization.StatementID) (bool, error) {
		var ok bool
		err := platformWork(t, ctx, pool, func(w Work) error {
			var err error
			ok, err = catalog.ContainsAssignment(ctx, w, rev, roles, ids)
			return err
		})
		return ok, err
	}
	if ok, err := check(1, []authorization.RoleID{PlatformAdministratorRoleID, PlatformAdministratorRoleID}, []authorization.StatementID{builtin}); err != nil || !ok {
		t.Fatal("built-in assignment unknown", err)
	}
	if ok, err := check(1, nil, nil); err != nil || !ok {
		t.Fatal("empty assignment refused", err)
	}
	if ok, err := check(1, []authorization.RoleID{"unknown"}, nil); err != nil || ok {
		t.Fatal("unknown role accepted", err)
	}
	if ok, err := check(1, nil, []authorization.StatementID{"AAAAAAAAAAAAAAAAAAAAAQ"}); err != nil || ok {
		t.Fatal("unknown statement accepted", err)
	}
	if _, err := check(0, []authorization.RoleID{PlatformAdministratorRoleID}, nil); err == nil {
		t.Fatal("zero revision accepted")
	}
	if _, err := check(2, []authorization.RoleID{PlatformAdministratorRoleID}, nil); !errors.Is(err, authorization.ErrRevisionConflict) {
		t.Fatal("stale revision was not a revision conflict", err)
	}
	// Retire the built-in role through a proper revision advance.
	tx, err := pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	advancePlatformRevision(t, ctx, tx, 2)
	if _, err := tx.Exec(ctx, `UPDATE identity.platform_roles SET retiring=true,version=2 WHERE role_id=$1`, string(PlatformAdministratorRoleID)); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal("revision-advanced retire refused", err)
	}
	var roles []authorization.RoleID
	var retiringStatements []authorization.StatementID
	if err := platformWork(t, ctx, pool, func(w Work) error {
		var err error
		roles, retiringStatements, err = catalog.Retiring(ctx, w, 2, []authorization.RoleID{"unknown", PlatformAdministratorRoleID, PlatformAdministratorRoleID}, []authorization.StatementID{builtin})
		return err
	}); err != nil || len(roles) != 1 || roles[0] != PlatformAdministratorRoleID || len(retiringStatements) != 0 {
		t.Fatal("retiring subset", err, roles, retiringStatements)
	}
	if ok, err := check(2, []authorization.RoleID{PlatformAdministratorRoleID}, nil); err != nil || !ok {
		t.Fatal("retiring role stopped counting as known", err)
	}
	if _, _, err := func() ([]authorization.RoleID, []authorization.StatementID, error) {
		var r []authorization.RoleID
		var s []authorization.StatementID
		err := platformWork(t, ctx, pool, func(w Work) error {
			var err error
			r, s, err = catalog.Retiring(ctx, w, 1, []authorization.RoleID{PlatformAdministratorRoleID}, nil)
			return err
		})
		return r, s, err
	}(); !errors.Is(err, authorization.ErrRevisionConflict) {
		t.Fatal("stale Retiring revision was not a revision conflict", err)
	}
}

// Stored bodies are the exact canonical bytes: reading them back decodes and
// recomputes the stored digest.
func TestPlatformCatalogDigestRecomputesFromStorage(t *testing.T) {
	ctx, pool, catalog := newSeededPlatformCatalog(t)
	rows, err := pool.Raw().Query(ctx, `SELECT statement_id,version,body,retiring FROM identity.platform_statements WHERE global_authority_id='deployment-a'`)
	if err != nil {
		t.Fatal(err)
	}
	var statements []platformCatalogStatement
	for rows.Next() {
		var s platformCatalogStatement
		var id string
		var version int64
		if err := rows.Scan(&id, &version, &s.Body, &s.Retiring); err != nil {
			t.Fatal(err)
		}
		if _, err := decodePlatformStatement(s.Body); err != nil {
			t.Fatal("stored body is not canonical", id)
		}
		s.ID, s.Version = authorization.StatementID(id), uint64(version)
		statements = append(statements, s)
	}
	if rows.Err() != nil {
		t.Fatal(rows.Err())
	}
	var history int
	if err := pool.Raw().QueryRow(ctx, `SELECT count(*) FROM identity.platform_statement_versions v JOIN identity.platform_statements s USING(global_authority_id,statement_id,version) WHERE v.body=s.body`).Scan(&history); err != nil || history != len(statements) {
		t.Fatal("history bodies differ from current bodies", err, history)
	}
	var role platformCatalogRole
	var roleID, ids string
	var version int64
	if err := pool.Raw().QueryRow(ctx, `SELECT r.role_id,r.version,r.name,r.retiring,(SELECT coalesce(jsonb_agg(statement_id ORDER BY statement_id),'[]'::jsonb)::text FROM identity.platform_role_statements b WHERE b.global_authority_id=r.global_authority_id AND b.role_id=r.role_id) FROM identity.platform_roles r`).Scan(&roleID, &version, &role.Name, &role.Retiring, &ids); err != nil {
		t.Fatal(err)
	}
	role.ID, role.Version = authorization.RoleID(roleID), uint64(version)
	if err := json.Unmarshal([]byte(ids), &role.Statements); err != nil {
		t.Fatal(err)
	}
	recomputed, err := platformCatalogDigest("deployment-a", 1, statements, []platformCatalogRole{role})
	snapshot, snapErr := catalog.Snapshot(ctx)
	if err != nil || snapErr != nil || recomputed != snapshot.Digest {
		t.Fatal("digest recomputed from storage differs", err, snapErr)
	}
}

// History is append-only for every ordinary role, TRUNCATE included, and a
// current-table write without a revision advance is refused at commit.
func TestPlatformCatalogHistoryAndRevisionGuards(t *testing.T) {
	ctx, pool, _ := newSeededPlatformCatalog(t)
	// The guard's xid8 to xid cast must keep working past the first xid epoch.
	var low string
	if err := pool.Raw().QueryRow(ctx, `SELECT '4294967297'::xid8::xid::text`).Scan(&low); err != nil || low != "1" {
		t.Fatal("xid8 to xid cast past the first epoch", err, low)
	}
	for _, table := range []string{"platform_policy_versions", "platform_statement_versions", "platform_role_versions"} {
		if _, err := pool.Raw().Exec(ctx, `UPDATE identity.`+table+` SET policy_version=policy_version`); err == nil {
			t.Fatal("immutable history updated", table)
		}
		if _, err := pool.Raw().Exec(ctx, `DELETE FROM identity.`+table); err == nil {
			t.Fatal("immutable history deleted", table)
		}
		if _, err := pool.Raw().Exec(ctx, `TRUNCATE identity.`+table+` CASCADE`); err == nil {
			t.Fatal("immutable history truncated", table)
		}
	}
	for name, sql := range map[string]string{
		"role update":       `UPDATE identity.platform_roles SET name='Changed'`,
		"statement update":  `UPDATE identity.platform_statements SET retiring=true`,
		"binding delete":    `DELETE FROM identity.platform_role_statements`,
		"authority unbound": `UPDATE identity.platform_roles SET version=version`,
		"no-op authority":   `WITH touched AS (UPDATE identity.platform_authorities SET updated_at=updated_at RETURNING 1) UPDATE identity.platform_roles SET name='Changed' WHERE EXISTS (SELECT 1 FROM touched)`,
	} {
		if _, err := pool.Raw().Exec(ctx, sql); err == nil {
			t.Fatal(name, "committed without a revision advance")
		}
	}
}

// A ContainsAssignment waiting on a concurrent revision advance observes the
// new revision and refuses its stale one.
func TestPlatformCatalogRevisionLockFencesConcurrentAdvance(t *testing.T) {
	ctx, pool, catalog := newSeededPlatformCatalog(t)
	advance, err := pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = advance.Rollback(context.Background()) }()
	advancePlatformRevision(t, ctx, advance, 2)
	result := make(chan error, 1)
	go func() {
		result <- platformWork(t, ctx, pool, func(w Work) error {
			_, err := catalog.ContainsAssignment(ctx, w, 1, []authorization.RoleID{PlatformAdministratorRoleID}, nil)
			return err
		})
	}()
	deadline := time.Now().Add(5 * time.Second)
	for {
		var waiting int
		if err := pool.Raw().QueryRow(ctx, `SELECT count(*) FROM pg_stat_activity WHERE datname=current_database() AND wait_event_type='Lock' AND query LIKE '%platform_authorities%FOR SHARE%'`).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("assignment check did not wait on the revision lock")
		}
		time.Sleep(10 * time.Millisecond)
	}
	select {
	case err := <-result:
		t.Fatal("assignment check passed the revision lock", err)
	default:
	}
	if err := advance.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-result; !errors.Is(err, authorization.ErrRevisionConflict) {
		t.Fatal("waiter did not observe the advanced revision", err)
	}
}

// Concurrent initializations seed exactly once; the loser conflicts.
func TestPlatformCatalogConcurrentInitializationSeedsOnce(t *testing.T) {
	ctx, pool := newPlatformCatalogStore(t)
	catalog, err := NewPlatformCatalog(pool, PlatformCatalogConfig{GlobalAuthorityID: "deployment-a", MaximumDuration: 2 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	results := make(chan error, 2)
	for range 2 {
		go func() {
			results <- platformWork(t, ctx, pool, func(w Work) error { _, err := catalog.InitializePlatformCatalog(ctx, w); return err })
		}()
	}
	var ok, conflicts int
	for range 2 {
		switch err := <-results; {
		case err == nil:
			ok++
		case errors.As(err, new(identity.ConflictError)):
			conflicts++
		default:
			t.Fatal("unexpected initialization error", err)
		}
	}
	var versions int
	if err := pool.Raw().QueryRow(ctx, `SELECT count(*) FROM identity.platform_policy_versions`).Scan(&versions); err != nil || ok != 1 || conflicts != 1 || versions != 1 {
		t.Fatal("initialization was not exactly once", ok, conflicts, versions, err)
	}
}
