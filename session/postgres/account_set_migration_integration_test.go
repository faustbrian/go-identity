//go:build integration

package postgres

import (
	"errors"
	"strings"
	"testing"

	migrations "github.com/faustbrian/go-migrations/v3"
	migrationdb "github.com/faustbrian/go-migrations/v3/postgres"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/stdlib"
)

func TestAccountSetMigrationNativeActiveMemberAndRunnerReplay(t *testing.T) {
	ctx, pool, _ := anonymousSessionDatabase(t)
	const tenant = "guest-tenant"
	const container = "owned-container-one"
	const other = "owned-container-two"
	var sessionsFile uint32
	if err := pool.Raw().QueryRow(ctx, `SELECT pg_relation_filenode('session_store.sessions'::regclass)`).Scan(&sessionsFile); err != nil {
		t.Fatal(err)
	}
	db := stdlib.OpenDB(*pool.Raw().Config().ConnConfig)
	defer db.Close()
	backend, err := migrationdb.New(db)
	if err != nil {
		t.Fatal(err)
	}
	runner, err := migrations.NewRunner(AccountSetMigrationSource{Schema: "session_store", Version: 138}, backend)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := runner.Up(ctx); err != nil {
		t.Fatal("apply optional account-set history", err)
	}
	open := `INSERT INTO session_store.session_account_sets(tenant_id,container_id,origin,audience,set_version,digest_version,digest,created_at,expires_at,active_session_id)
 VALUES($1,$2,'https://identity.example','identity-service',1,1,$3,'2026-01-01T12:00:00.000000000Z','2026-01-01T13:00:00.000000000Z',$4)`
	join := `INSERT INTO session_store.session_account_members(tenant_id,container_id,slot,session_id,family_id,user_id) VALUES($1,$2,$3,$4,$5,$6)`
	var digest [32]byte
	digest[0] = 7
	tx, err := pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, open, tenant, container, digest[:], "session-a"); err != nil {
		t.Fatal("start set before its first member in the same transaction", err)
	}
	if _, err := tx.Exec(ctx, join, tenant, container, int16(1), "session-a", "family-a", "user-a"); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal("exact member did not satisfy the deferred pointer", err)
	}
	digest[0] = 8
	if _, err := pool.Raw().Exec(ctx, open, tenant, other, digest[:], nil); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Raw().Exec(ctx, join, tenant, other, int16(1), "session-b", "family-b", "user-b"); err != nil {
		t.Fatal(err)
	}
	changeAudience := `UPDATE session_store.session_account_sets SET audience=$3 WHERE tenant_id=$1 AND container_id=$2`
	if _, err := pool.Raw().Exec(ctx, changeAudience, tenant, other, strings.Repeat("x", 256)); err != nil {
		t.Fatal("maximum supported audience rejected", err)
	}
	for _, value := range []string{"", strings.Repeat("x", 257), "non ASCII\u00e9", "space inside"} {
		var invalidAudience *pgconn.PgError
		if _, err := pool.Raw().Exec(ctx, changeAudience, tenant, other, value); !errors.As(err, &invalidAudience) || invalidAudience.Code != "23514" {
			t.Fatal("invalid audience passed the storage constraint", err)
		}
	}
	var failed *pgconn.PgError
	if _, err := pool.Raw().Exec(ctx, `UPDATE session_store.session_account_sets SET active_session_id=$3,set_version=2 WHERE tenant_id=$1 AND container_id=$2`, tenant, container, "session-b"); !errors.As(err, &failed) || failed.Code != "23503" || failed.ConstraintName != "session_account_sets_active_member" {
		t.Fatal("active locator referenced another container", err)
	}
	if _, err := pool.Raw().Exec(ctx, join, tenant, container, int16(9), "session-c", "family-c", "user-c"); !errors.As(err, &failed) || failed.Code != "23514" {
		t.Fatal("unbounded member slot admitted", err)
	}
	if _, err := pool.Raw().Exec(ctx, join, tenant, other, int16(2), "session-a", "family-a", "user-a"); !errors.As(err, &failed) || failed.Code != "23505" {
		t.Fatal("the same original session was enrolled in two containers", err)
	}
	if _, err := runner.Up(ctx); err != nil {
		t.Fatal("replay optional account-set history", err)
	}
	var gotActive, version string
	if err := pool.Raw().QueryRow(ctx, `SELECT active_session_id,set_version::text FROM session_store.session_account_sets WHERE tenant_id=$1 AND container_id=$2`, tenant, container).Scan(&gotActive, &version); err != nil || gotActive != "session-a" || version != "1" {
		t.Fatal("replay or invalid pointer altered the original committed set", err)
	}
	var afterFile uint32
	if err := pool.Raw().QueryRow(ctx, `SELECT pg_relation_filenode('session_store.sessions'::regclass)`).Scan(&afterFile); err != nil || afterFile != sessionsFile {
		t.Fatal("optional history rewrote the original session table", err)
	}
}
