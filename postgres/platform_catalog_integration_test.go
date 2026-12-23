//go:build integration

package postgres

import (
	"context"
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
	pool, err := database.Connect(ctx, database.Config{DSN: dsn, MaxConns: 2, Configure: func(c *database.PoolConfig) error { c.ConnConfig.Database = name; return nil }})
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

// platformWork runs use inside one transaction as a kernel Work and commits.
func platformWork(t *testing.T, ctx context.Context, pool *database.Pool, use func(Work) error) error {
	t.Helper()
	tx, err := pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	bounded, cancel := context.WithTimeout(ctx, 5*time.Second)
	w := Work{state: &workState{tx: tx, ctx: bounded, cancel: cancel, binding: identity.CommandBinding{TenantID: "control-plane"}, generation: 1}}
	err = use(w)
	cancel()
	if err != nil {
		_ = tx.Rollback(ctx)
		return err
	}
	return tx.Commit(ctx)
}

func TestPlatformCatalogSeedsBuiltinsAndFencesRevisions(t *testing.T) {
	ctx, pool := newPlatformCatalogStore(t)
	catalog, err := NewPlatformCatalog(pool, PlatformCatalogConfig{GlobalAuthorityID: "deployment-a", MaximumDuration: 2 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := catalog.CurrentRevision(ctx); !errors.As(err, new(identity.UnavailableError)) {
		t.Fatal("uninitialized catalog reported a revision", err)
	}
	command, _ := identity.NewCommandID()
	var seeded PlatformCatalogSnapshot
	if err := platformWork(t, ctx, pool, func(w Work) error {
		var err error
		seeded, err = catalog.InitializePlatformCatalog(ctx, w, command)
		return err
	}); err != nil {
		t.Fatal("initialize", err)
	}
	statements, role, _ := platformBuiltinCatalog()
	want, _ := platformCatalogDigest("deployment-a", 1, statements, []platformCatalogRole{role})
	snapshot, err := catalog.Snapshot(ctx)
	if err != nil || snapshot != seeded || snapshot.PolicyVersion != 1 || snapshot.RoleCount != 1 || snapshot.StatementCount != len(platformBuiltinActions) || snapshot.Digest != want {
		t.Fatal("seeded snapshot", err, snapshot)
	}
	again, _ := identity.NewCommandID()
	if err := platformWork(t, ctx, pool, func(w Work) error { _, err := catalog.InitializePlatformCatalog(ctx, w, again); return err }); !errors.As(err, new(identity.ConflictError)) {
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
	for _, stale := range []authorization.Revision{2, 0} {
		if _, err := check(stale, []authorization.RoleID{PlatformAdministratorRoleID}, nil); err == nil {
			t.Fatal("revision accepted", stale)
		}
	}
	if _, err := check(2, []authorization.RoleID{PlatformAdministratorRoleID}, nil); !errors.Is(err, authorization.ErrRevisionConflict) {
		t.Fatal("stale revision was not a revision conflict", err)
	}
	if _, err := pool.Raw().Exec(ctx, `UPDATE identity.platform_roles SET retiring=true WHERE role_id=$1`, string(PlatformAdministratorRoleID)); err != nil {
		t.Fatal(err)
	}
	var roles []authorization.RoleID
	var retiringStatements []authorization.StatementID
	if err := platformWork(t, ctx, pool, func(w Work) error {
		var err error
		roles, retiringStatements, err = catalog.Retiring(ctx, w, 1, []authorization.RoleID{"unknown", PlatformAdministratorRoleID, PlatformAdministratorRoleID}, []authorization.StatementID{builtin})
		return err
	}); err != nil || len(roles) != 1 || roles[0] != PlatformAdministratorRoleID || len(retiringStatements) != 0 {
		t.Fatal("retiring subset", err, roles, retiringStatements)
	}
	if ok, err := check(1, []authorization.RoleID{PlatformAdministratorRoleID}, nil); err != nil || !ok {
		t.Fatal("retiring role stopped counting as known", err)
	}
	for _, table := range []string{"platform_policy_versions", "platform_statement_versions", "platform_role_versions"} {
		if _, err := pool.Raw().Exec(ctx, `UPDATE identity.`+table+` SET policy_version=policy_version`); err == nil {
			t.Fatal("immutable history updated", table)
		}
		if _, err := pool.Raw().Exec(ctx, `DELETE FROM identity.`+table); err == nil {
			t.Fatal("immutable history deleted", table)
		}
	}
}
