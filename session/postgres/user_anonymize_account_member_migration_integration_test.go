//go:build integration

package postgres

import (
	"context"
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	migrationdb "github.com/faustbrian/go-migrations/v3/postgres"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/stdlib"
)

func TestUserAnonymizeAccountMemberMigrationNativePopulatedReadiness(t *testing.T) {
	ctx, pool, _ := anonymousSessionDatabase(t)
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	db := stdlib.OpenDB(*pool.Raw().Config().ConnConfig)
	defer db.Close()
	backend, err := migrationdb.New(db)
	if err != nil {
		t.Fatal(err)
	}
	var composed fixtureSource
	apply := func(source migrations.Source) *migrations.Runner {
		t.Helper()
		steps, err := source.Load(ctx)
		if err != nil {
			t.Fatal("load native migration history", err)
		}
		composed = append(composed, steps...)
		runner, err := migrations.NewRunner(composed, backend)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := runner.Up(ctx); err != nil {
			t.Fatal("apply native migration history", err)
		}
		return runner
	}
	apply(AccountSetMigrationSource{Schema: "session_store", Version: 138})
	cleaner, err := NewAnonymizedSessionAccountMemberCleaner(pool, Config{Schema: "session_store", MaximumDuration: 2 * time.Second}, kernel.StatusConsumerContract{Version: 1, Fingerprint: [32]byte{1}}, 1)
	if err != nil {
		t.Fatal(err)
	}
	var unavailable identity.UnavailableError
	if err := cleaner.CheckReady(ctx); !errors.As(err, &unavailable) {
		t.Fatal("an absent physical subject index was treated as ready", err)
	}
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO session_store.session_account_sets
 (tenant_id,container_id,origin,audience,set_version,digest_version,digest,created_at,expires_at)
 VALUES('tenant-a','owned-container-one','https://identity.example','identity-service',1,1,decode(repeat('01',32),'hex'),'2026-01-01T12:00:00.000000000Z','2026-01-01T13:00:00.000000000Z'),
 ('tenant-a','owned-container-two','https://identity.example','identity-service',1,1,decode(repeat('02',32),'hex'),'2026-01-01T12:00:00.000000000Z','2026-01-01T13:00:00.000000000Z'),
 ('tenant-b','owned-container-one','https://identity.example','identity-service',1,1,decode(repeat('03',32),'hex'),'2026-01-01T12:00:00.000000000Z','2026-01-01T13:00:00.000000000Z');
 INSERT INTO session_store.session_account_members(tenant_id,container_id,slot,session_id,family_id,user_id)
 VALUES('tenant-a','owned-container-one',1,'session-one','family-one','subject'),
 ('tenant-a','owned-container-two',1,'session-two','family-two','subject'),
 ('tenant-a','owned-container-two',2,'session-three','family-three','unrelated'),
 ('tenant-b','owned-container-one',1,'session-one','family-one','subject')`); err != nil {
		t.Fatal("populate native memberships before installing the subject index", err)
	}
	const snapshot = `SELECT
 (SELECT jsonb_agg(to_jsonb(s) ORDER BY tenant_id,container_id)::text FROM session_store.session_account_sets s),
 (SELECT jsonb_agg(to_jsonb(m) ORDER BY tenant_id,container_id,slot)::text FROM session_store.session_account_members m),
 pg_relation_filenode('session_store.session_account_members'::regclass)`
	var setsBefore, membersBefore string
	var fileBefore uint32
	if err := pool.Raw().QueryRow(ctx, snapshot).Scan(&setsBefore, &membersBefore, &fileBefore); err != nil {
		t.Fatal(err)
	}
	source := UserAnonymizeAccountMemberMigrationSource{Schema: "session_store", Version: 140}
	runner := apply(source)
	if err := cleaner.CheckReady(ctx); err != nil {
		t.Fatal("selected cleaner did not recognize the installed index", err)
	}
	var valid, ready, unique, plain bool
	var keys, attributes int
	var method, columns string
	if err := pool.Raw().QueryRow(ctx, `SELECT i.indisvalid,i.indisready,i.indisunique,
 i.indpred IS NULL AND i.indexprs IS NULL,i.indnkeyatts,i.indnatts,am.amname,
 (SELECT string_agg(a.attname,',' ORDER BY k.ordinality)
  FROM unnest(i.indkey) WITH ORDINALITY AS k(attnum,ordinality)
  JOIN pg_attribute a ON a.attrelid=i.indrelid AND a.attnum=k.attnum)
 FROM pg_index i
 JOIN pg_class x ON x.oid=i.indexrelid
 JOIN pg_namespace n ON n.oid=x.relnamespace
 JOIN pg_am am ON am.oid=x.relam
 WHERE n.nspname='session_store' AND x.relname='session_account_subject_order'
 AND i.indrelid='session_store.session_account_members'::regclass`).Scan(&valid, &ready, &unique, &plain, &keys, &attributes, &method, &columns); err != nil || !valid || !ready || unique || !plain || keys != 3 || attributes != 3 || method != "btree" || columns != "tenant_id,user_id,container_id" {
		t.Fatal("populated native index is not ready and valid with the exact canonical keys", valid, ready, unique, plain, keys, attributes, method, columns, err)
	}
	if _, err := runner.Up(ctx); err != nil {
		t.Fatal("replay immutable native subject-index history", err)
	}
	var setsAfter, membersAfter string
	var fileAfter uint32
	if err := pool.Raw().QueryRow(ctx, snapshot).Scan(&setsAfter, &membersAfter, &fileAfter); err != nil || setsAfter != setsBefore || membersAfter != membersBefore || fileAfter != fileBefore {
		t.Fatal("concurrent index installation or replay changed memberships, sets or table storage", err)
	}
	history, err := source.Load(ctx)
	if err != nil || len(history) != 1 {
		t.Fatal(err)
	}
	if _, err := pool.Raw().Exec(ctx, history[0].UpSQL()); err == nil {
		t.Fatal("existing canonical index was silently adopted")
	} else if failure, ok := errors.AsType[*pgconn.PgError](err); !ok || failure.Code != "42P07" {
		t.Fatal("unexpected duplicate-index failure", err)
	}
}
