//go:build integration

package postgres

import (
	"errors"
	"testing"

	migrations "github.com/faustbrian/go-migrations/v3"
	migrationdb "github.com/faustbrian/go-migrations/v3/postgres"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/stdlib"
)

func TestTeamSelectionMigrationPreservesPopulatedSessionsAndCascadesWithinTenant(t *testing.T) {
	ctx, pool, _ := anonymousSessionDatabase(t)
	precursor := testSession(t)
	spec, err := precursor.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	payload, expiry, err := encodeRecord(precursor)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version)
 VALUES('tenant-a','user-a','active',1),('tenant-b','user-a','active',1);
INSERT INTO session_store.families(tenant_id,family_id,user_id,version,state,issued_at)
 VALUES('tenant-a','family-a','user-a',18446744073709551615,'active','2026-10-03T00:00:00.123456789Z'),
 ('tenant-b','family-a','user-a',18446744073709551615,'active','2026-10-03T00:00:00.123456789Z')`); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO session_store.sessions(tenant_id,session_id,user_id,family_id,version,family_version,state,digest_version,digest,expires_at,record)
 VALUES('tenant-a','session-a','user-a','family-a',18446744073709551615,18446744073709551615,'active',$1,$2,$3,$4::jsonb)`, int64(spec.Lookup.KeyVersion), spec.Lookup.Sum[:], expiry, string(payload)); err != nil {
		t.Fatal(err)
	}
	// This second structural predecessor shares its session ID across tenants.
	// The sidecar's foreign key must bind the complete tenant/session identity.
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO session_store.sessions
 SELECT 'tenant-b',session_id,user_id,family_id,version,family_version,state,digest_version,digest,expires_at,
 jsonb_set(record,'{TenantID}','"tenant-b"')
 FROM session_store.sessions WHERE tenant_id='tenant-a' AND session_id='session-a'`); err != nil {
		t.Fatal(err)
	}
	predecessorSnapshot := func() string {
		t.Helper()
		var snapshot string
		if err := pool.Raw().QueryRow(ctx, `SELECT jsonb_build_object(
 'users',(SELECT jsonb_agg(to_jsonb(u) ORDER BY tenant_id,user_id) FROM identity.users u),
 'families',(SELECT jsonb_agg(to_jsonb(f) ORDER BY tenant_id,family_id) FROM session_store.families f),
 'sessions',(SELECT jsonb_agg(to_jsonb(s) ORDER BY tenant_id,session_id) FROM session_store.sessions s))::text`).Scan(&snapshot); err != nil {
			t.Fatal(err)
		}
		return snapshot
	}
	wantPredecessor := predecessorSnapshot()
	db := stdlib.OpenDB(*pool.Raw().Config().ConnConfig)
	defer db.Close()
	backend, err := migrationdb.New(db)
	if err != nil {
		t.Fatal(err)
	}
	source := TeamSelectionMigrationSource{Schema: "session_store", Version: 160}
	runner, err := migrations.NewRunner(source, backend)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := runner.Up(ctx); err != nil {
		t.Fatal("install empty team preferences after populated sessions", err)
	}
	var count int
	if err := pool.Raw().QueryRow(ctx, `SELECT count(*) FROM session_store.team_selections`).Scan(&count); err != nil || count != 0 {
		t.Fatal("migration manufactured a team preference", err)
	}
	if err := pool.Raw().QueryRow(ctx, `SELECT count(*) FROM pg_indexes WHERE schemaname='session_store' AND tablename='team_selections' AND indexname='team_selections_pkey'`).Scan(&count); err != nil || count != 1 {
		t.Fatal("team preferences lack their scoped primary index", err)
	}
	if err := pool.Raw().QueryRow(ctx, `SELECT count(*) FROM pg_indexes WHERE schemaname='session_store' AND tablename='team_selections'`).Scan(&count); err != nil || count != 1 {
		t.Fatal("team preferences unexpectedly added another index", err)
	}
	const insert = `INSERT INTO session_store.team_selections(tenant_id,session_id,session_version,preference_version,organization_id,team_id) VALUES($1,$2,$3,$4,$5,$6)`
	requireDenied := func(code string, args ...any) {
		t.Helper()
		var denied *pgconn.PgError
		if _, err := pool.Raw().Exec(ctx, insert, args...); !errors.As(err, &denied) || denied.Code != code {
			t.Fatalf("want PostgreSQL rejection %s: %v", code, err)
		}
	}
	requireDenied("23503", "tenant-c", "session-a", "1", "1", "opaque-org", "opaque-team")
	requireDenied("23503", "tenant-a", "missing-session", "1", "1", "opaque-org", "opaque-team")
	for _, version := range []string{"0", "-1", "1.1", "18446744073709551616"} {
		requireDenied("23514", "tenant-a", "session-a", version, "1", "opaque-org", "opaque-team")
		requireDenied("23514", "tenant-a", "session-a", "1", version, "opaque-org", "opaque-team")
	}
	for _, row := range [][]any{
		{"tenant-a", "session-a", nil, "1", "opaque-org", "opaque-team"},
		{"tenant-a", "session-a", "1", nil, "opaque-org", "opaque-team"},
	} {
		requireDenied("23502", row...)
	}
	for _, row := range [][]any{
		{"tenant-a", "session-a", "1", "1", "", "opaque-team"},
		{"tenant-a", "session-a", "1", "1", "opaque-org", "bad team"},
		{"tenant-a", "session-a", "1", "1", nil, "opaque-team"},
		{"tenant-a", "session-a", "1", "1", "opaque-org", nil},
	} {
		requireDenied("23514", row...)
	}
	for _, tenant := range []string{"tenant-a", "tenant-b"} {
		preferenceVersion := "1"
		if tenant == "tenant-b" {
			preferenceVersion = "18446744073709551615"
		}
		if _, err := pool.Raw().Exec(ctx, insert, tenant, "session-a", "18446744073709551615", preferenceVersion, "unresolved-org", "unresolved-team"); err != nil {
			t.Fatal("opaque selected dimensions or maximum positive session version rejected", err)
		}
	}
	requireDenied("23505", "tenant-a", "session-a", "1", "1", "another-org", "another-team")
	if _, err := pool.Raw().Exec(ctx, `UPDATE session_store.team_selections
 SET preference_version=2,organization_id=NULL,team_id=NULL
 WHERE tenant_id='tenant-a' AND session_id='session-a'`); err != nil {
		t.Fatal("explicit none preference could not retain its current revision", err)
	}
	var cleared bool
	if err := pool.Raw().QueryRow(ctx, `SELECT preference_version=2 AND organization_id IS NULL AND team_id IS NULL
 FROM session_store.team_selections WHERE tenant_id='tenant-a' AND session_id='session-a'`).Scan(&cleared); err != nil || !cleared {
		t.Fatal("clear did not retain the current preference revision", err)
	}
	if _, err := runner.Up(ctx); err != nil {
		t.Fatal("replay installed team preference migration", err)
	}
	if got := predecessorSnapshot(); got != wantPredecessor {
		t.Fatal("migration, validation attempts or replay changed incumbent sessions")
	}
	if _, err := pool.Raw().Exec(ctx, `DELETE FROM session_store.sessions WHERE tenant_id='tenant-a' AND session_id='session-a'`); err != nil {
		t.Fatal("session payload cleanup did not cascade team preference", err)
	}
	var deleted, retained int
	if err := pool.Raw().QueryRow(ctx, `SELECT
 (SELECT count(*) FROM session_store.team_selections WHERE tenant_id='tenant-a'),
 (SELECT count(*) FROM session_store.team_selections WHERE tenant_id='tenant-b' AND session_id='session-a')`).Scan(&deleted, &retained); err != nil || deleted != 0 || retained != 1 {
		t.Fatal("session deletion retained owned preference or crossed tenant scope", deleted, retained, err)
	}
}
