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

func TestLastLoginMethodMigrationConsentIsolationAndHardDelete(t *testing.T) {
	ctx, pool, _ := anonymousSessionDatabase(t)
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version)
 VALUES('tenant-a','user-a','active',1),('method-tenant','tracked-user','active',1),
 ('other-tenant','tracked-user','active',1),('other-tenant','foreign-user','active',1)`); err != nil {
		t.Fatal(err)
	}
	precursor := testSession(t)
	spec, err := precursor.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	payload, expiry, err := encodeRecord(precursor)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO session_store.families(tenant_id,family_id,user_id,version,state,issued_at)
 VALUES('tenant-a','family-a','user-a',18446744073709551615,'active',$1)`, spec.IssuedAt.UTC().Format(storedTimeLayout)); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO session_store.sessions(tenant_id,session_id,user_id,family_id,version,family_version,state,digest_version,digest,expires_at,record)
 VALUES('tenant-a','session-a','user-a','family-a',18446744073709551615,18446744073709551615,'active',$1,$2,$3,$4::jsonb)`, int64(spec.Lookup.KeyVersion), spec.Lookup.Sum[:], expiry, string(payload)); err != nil {
		t.Fatal(err)
	}
	precursorSnapshot := func() string {
		t.Helper()
		var snapshot string
		if err := pool.Raw().QueryRow(ctx, `SELECT jsonb_build_object(
 'user',(SELECT to_jsonb(u) FROM identity.users u WHERE tenant_id='tenant-a' AND user_id='user-a'),
 'family',(SELECT to_jsonb(f) FROM session_store.families f WHERE tenant_id='tenant-a' AND family_id='family-a'),
 'session',(SELECT to_jsonb(s) FROM session_store.sessions s WHERE tenant_id='tenant-a' AND session_id='session-a'))::text`).Scan(&snapshot); err != nil {
			t.Fatal(err)
		}
		return snapshot
	}
	wantPrecursor := precursorSnapshot()
	var absent bool
	if err := pool.Raw().QueryRow(ctx, `SELECT to_regclass('session_store.last_login_methods') IS NULL`).Scan(&absent); err != nil || !absent {
		t.Fatal("precursor unexpectedly contains tracking storage", err)
	}

	db := stdlib.OpenDB(*pool.Raw().Config().ConnConfig)
	defer db.Close()
	backend, err := migrationdb.New(db)
	if err != nil {
		t.Fatal(err)
	}
	source := LastLoginMethodMigrationSource{Schema: "session_store", Version: 160, ValidationVersion: 161}
	history, err := source.Load(ctx)
	if err != nil || len(history) != 2 {
		t.Fatalf("want separate expansion and validation: %v", err)
	}
	apply := func(source migrations.Source) {
		t.Helper()
		runner, err := migrations.NewRunner(source, backend)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := runner.Up(ctx); err != nil {
			t.Fatal("apply optional tracking history", err)
		}
	}
	apply(fixtureSource(history[:1]))
	var validated bool
	if err := pool.Raw().QueryRow(ctx, `SELECT convalidated FROM pg_constraint WHERE conrelid='session_store.last_login_methods'::regclass AND conname='last_login_methods_user_v1'`).Scan(&validated); err != nil || validated {
		t.Fatal("foreign key validation did not have its own transaction", err)
	}
	var count int
	if err := pool.Raw().QueryRow(ctx, `SELECT count(*) FROM session_store.last_login_methods`).Scan(&count); err != nil || count != 0 {
		t.Fatal("migration opted existing users into tracking", err)
	}

	const consented = "2026-01-01T12:00:00.000000000Z"
	const observed = "2026-01-01T12:01:00.000000000Z"
	const expires = "2026-01-02T12:01:00.000000000Z"
	const insert = `INSERT INTO session_store.last_login_methods(tenant_id,user_id,namespace,notice_version,consented_at,method,observed_at,expires_at)
 VALUES($1,$2,$3,'notice-v1',$4,$5,$6,$7)`
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO session_store.last_login_methods(tenant_id,user_id,namespace,notice_version,consented_at)
 VALUES('method-tenant','tracked-user','signin','notice-v1',$1)`, consented); err != nil {
		t.Fatal("explicit consent without an observation rejected", err)
	}
	var noObservation bool
	if err := pool.Raw().QueryRow(ctx, `SELECT method IS NULL AND observed_at IS NULL AND expires_at IS NULL FROM session_store.last_login_methods WHERE tenant_id='method-tenant' AND user_id='tracked-user' AND namespace='signin'`).Scan(&noObservation); err != nil || !noObservation {
		t.Fatal("consent manufactured a successful login observation", err)
	}
	requireDenied := func(query, code, constraint string, args ...any) {
		t.Helper()
		var denied *pgconn.PgError
		if _, err := pool.Raw().Exec(ctx, query, args...); !errors.As(err, &denied) || denied.Code != code || denied.ConstraintName != constraint {
			t.Fatalf("want %s from %s: %v", code, constraint, err)
		}
	}
	requireDenied(insert, "23503", "last_login_methods_user_v1", "method-tenant", "foreign-user", "signin", consented, nil, nil, nil)
	apply(source)
	if err := pool.Raw().QueryRow(ctx, `SELECT convalidated FROM pg_constraint WHERE conrelid='session_store.last_login_methods'::regclass AND conname='last_login_methods_user_v1'`).Scan(&validated); err != nil || !validated {
		t.Fatal("foreign key was not validated by the second version", err)
	}

	const update = `UPDATE session_store.last_login_methods SET method=$1,observed_at=$2,expires_at=$3 WHERE tenant_id='method-tenant' AND user_id='tracked-user' AND namespace='signin'`
	for _, observation := range [][]any{
		{"password", nil, nil}, {nil, observed, nil}, {nil, nil, expires},
		{"password", observed, nil}, {"password", nil, expires}, {nil, observed, expires},
	} {
		requireDenied(update, "23514", "last_login_methods_observation_v1", observation...)
	}
	for _, method := range []string{"", "OIDC:custom", "-password", "oidc/provider", strings.Repeat("a", 65)} {
		requireDenied(update, "23514", "last_login_methods_method_v1", method, observed, expires)
	}
	requireDenied(update, "23514", "last_login_methods_observed_at_v1", "password", "2026-01-01T11:59:59.999999999Z", expires)
	requireDenied(update, "23514", "last_login_methods_expires_at_v1", "password", observed, observed)
	if _, err := pool.Raw().Exec(ctx, update, "oidc:custom-provider.v1", consented, expires); err != nil {
		t.Fatal("custom method or observation at the consent boundary rejected", err)
	}
	if _, err := pool.Raw().Exec(ctx, insert, "method-tenant", "tracked-user", "other-namespace", consented, strings.Repeat("a", 64), observed, expires); err != nil {
		t.Fatal("independent namespace or maximum-length method rejected", err)
	}
	if _, err := pool.Raw().Exec(ctx, insert, "other-tenant", "tracked-user", "signin", consented, "password", observed, expires); err != nil {
		t.Fatal("independent tenant observation rejected", err)
	}
	requireDenied(insert, "23505", "last_login_methods_pkey", "method-tenant", "tracked-user", "signin", consented, nil, nil, nil)
	apply(source)
	if _, err := pool.Raw().Exec(ctx, `DELETE FROM identity.users WHERE tenant_id='method-tenant' AND user_id='tracked-user'`); err != nil {
		t.Fatal("hard deletion did not erase owned observations", err)
	}
	var deleted, retained int
	if err := pool.Raw().QueryRow(ctx, `SELECT
 (SELECT count(*) FROM session_store.last_login_methods WHERE tenant_id='method-tenant'),
 (SELECT count(*) FROM session_store.last_login_methods WHERE tenant_id='other-tenant' AND user_id='tracked-user' AND method='password')`).Scan(&deleted, &retained); err != nil || deleted != 0 || retained != 1 {
		t.Fatalf("hard deletion crossed tenant or retained owned rows: deleted=%d retained=%d: %v", deleted, retained, err)
	}
	if got := precursorSnapshot(); got != wantPrecursor {
		t.Fatal("tracking migration, replay or deletion changed the unrelated user/session precursor")
	}
}
