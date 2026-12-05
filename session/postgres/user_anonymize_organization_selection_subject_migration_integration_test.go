//go:build integration

package postgres

import (
	"context"
	"errors"
	"os"
	"slices"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	migrationdb "github.com/faustbrian/go-migrations/v3/postgres"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/stdlib"
)

func TestUserAnonymizeOrganizationSelectionSubjectMigrationNativePopulatedReadiness(t *testing.T) {
	dsn := os.Getenv("IDENTITY_POSTGRES_TEST_DSN")
	config, err := pgx.ParseConfig(dsn)
	if dsn == "" || err != nil || config.Host != "127.0.0.1" || config.Database != "identity_test" {
		t.Fatal("explicit disposable loopback identity_test required")
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	admin, err := pgx.ConnectConfig(ctx, config)
	if err != nil {
		t.Fatal("isolated cluster unavailable")
	}
	defer admin.Close(context.Background())
	id, err := identity.NewSubjectID()
	if err != nil {
		t.Fatal(err)
	}
	name := "selection_subject_" + string(id)
	quoted := pgx.Identifier{name}.Sanitize()
	if _, err := admin.Exec(ctx, "CREATE DATABASE "+quoted); err != nil {
		t.Fatal("create isolated database", err)
	}
	defer func() {
		cleanup, stop := context.WithTimeout(context.Background(), 3*time.Second)
		defer stop()
		if _, err := admin.Exec(cleanup, "DROP DATABASE "+quoted); err != nil {
			t.Error("database cleanup", err)
		}
	}()
	config.Database = name
	db := stdlib.OpenDB(*config)
	defer db.Close()
	backend, err := migrationdb.New(db)
	if err != nil {
		t.Fatal(err)
	}
	var history fixtureSource
	appendHistory := func(source migrations.Source) {
		t.Helper()
		steps, err := source.Load(ctx)
		if err != nil {
			t.Fatal("load native migration history", err)
		}
		history = append(history, steps...)
	}
	apply := func() *migrations.Runner {
		t.Helper()
		runner, err := migrations.NewRunner(history, backend)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := runner.Up(ctx); err != nil {
			t.Fatal("apply complete native history", err)
		}
		return runner
	}
	appendHistory(kernel.MigrationSource{})
	appendHistory(MigrationSource{Schema: "session_store", Version: 20})
	appendHistory(OrganizationSelectionMigrationSource{Schema: "session_store", Version: 31})
	original := slices.Clone(history)
	apply()
	if _, err := db.ExecContext(ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version)
 VALUES('tenant-a','subject','active',1),('tenant-a','unrelated','active',1),('tenant-b','subject','active',1);
 INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 SELECT decode(repeat(seed,16),'hex'),tenant,'identity.organization.active-set',decode(repeat('01',32),'hex'),1,decode('a0','hex')
 FROM (VALUES('01','tenant-a'),('02','tenant-a'),('03','tenant-a'),('04','tenant-b')) v(seed,tenant);
 INSERT INTO identity.commands(command_id,tenant_id,purpose)
 SELECT command_id,tenant_id,purpose FROM identity.identity_command_id_claims;
 INSERT INTO session_store.organization_selections(tenant_id,command_id,purpose,user_id,session_id,before_version,after_version,
 binding_digest,source_digest,successor_digest,source_record,successor_record)
 SELECT tenant,decode(repeat(seed,16),'hex'),'identity.organization.active-set',subject,session,1,2,
 decode(repeat('01',32),'hex'),decode(repeat('02',32),'hex'),decode(repeat('03',32),'hex'),'{"retained":"source"}'::jsonb,'{"retained":"successor"}'::jsonb
 FROM (VALUES('tenant-a','01','subject','session-one'),('tenant-a','02','subject','session-two'),
 ('tenant-a','03','unrelated','session-three'),('tenant-b','04','subject','session-one')) v(tenant,seed,subject,session)`); err != nil {
		t.Fatal("populate unchanged native organization-selection history", err)
	}
	const snapshot = `SELECT
 (SELECT jsonb_agg(jsonb_build_object('row',to_jsonb(u),'tuple',ctid::text,'transaction',xmin::text) ORDER BY tenant_id,command_id)::text FROM session_store.organization_selections u),
 (SELECT jsonb_agg(to_jsonb(c) ORDER BY tenant_id,command_id)::text FROM identity.commands c),
 pg_relation_filenode('session_store.organization_selections'::regclass),
 pg_relation_size('session_store.organization_selections'::regclass)`
	var selectionsBefore, commandsBefore string
	var fileBefore uint32
	var bytesBefore int64
	if err := db.QueryRowContext(ctx, snapshot).Scan(&selectionsBefore, &commandsBefore, &fileBefore, &bytesBefore); err != nil {
		t.Fatal(err)
	}
	var installed bool
	if err := db.QueryRowContext(ctx, `SELECT to_regclass('session_store.organization_selections_subject_order') IS NOT NULL`).Scan(&installed); err != nil || installed {
		t.Fatal("base history unexpectedly supplied the optional subject index", installed, err)
	}
	source := UserAnonymizeOrganizationSelectionSubjectMigrationSource{Schema: "session_store", Version: 170}
	appendHistory(source)
	if !slices.Equal(history[:len(original)], original) {
		t.Fatal("optional source changed original migration history")
	}
	runner := apply()
	var valid, ready, unique, plain bool
	var keys, attributes int
	var method, columns, predicate string
	if err := db.QueryRowContext(ctx, `SELECT i.indisvalid,i.indisready,i.indisunique,
 i.indexprs IS NULL,i.indnkeyatts,i.indnatts,am.amname,
 (SELECT string_agg(a.attname,',' ORDER BY k.ordinality)
  FROM unnest(i.indkey) WITH ORDINALITY AS k(attnum,ordinality)
  JOIN pg_attribute a ON a.attrelid=i.indrelid AND a.attnum=k.attnum),
 pg_get_expr(i.indpred,i.indrelid)
 FROM pg_index i
 JOIN pg_class x ON x.oid=i.indexrelid
 JOIN pg_namespace n ON n.oid=x.relnamespace
 JOIN pg_am am ON am.oid=x.relam
 WHERE n.nspname='session_store' AND x.relname='organization_selections_subject_order'
 AND i.indrelid='session_store.organization_selections'::regclass`).Scan(&valid, &ready, &unique, &plain, &keys, &attributes, &method, &columns, &predicate); err != nil || !valid || !ready || unique || !plain || keys != 3 || attributes != 3 || method != "btree" || columns != "tenant_id,user_id,command_id" || predicate != "(source_record IS NOT NULL)" {
		t.Fatal("populated native index is not ready and valid with exact canonical keys and retention predicate", valid, ready, unique, plain, keys, attributes, method, columns, predicate, err)
	}
	if _, err := runner.Up(ctx); err != nil {
		t.Fatal("replay complete immutable native history", err)
	}
	if _, err := db.ExecContext(ctx, `UPDATE identity.users SET status='anonymized',version=2 WHERE tenant_id='tenant-a' AND user_id='subject'`); err != nil {
		t.Fatal("stage terminal subject without a disposal consumer", err)
	}
	var selectionsAfter, commandsAfter string
	var fileAfter uint32
	var bytesAfter int64
	if err := db.QueryRowContext(ctx, snapshot).Scan(&selectionsAfter, &commandsAfter, &fileAfter, &bytesAfter); err != nil || selectionsAfter != selectionsBefore || commandsAfter != commandsBefore || fileAfter != fileBefore || bytesAfter != bytesBefore {
		t.Fatal("index installation, replay or terminal status changed retained organization selections, commands or table storage", err)
	}
	steps, err := source.Load(ctx)
	if err != nil || len(steps) != 1 {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, steps[0].UpSQL()); err == nil {
		t.Fatal("existing canonical index was silently adopted")
	} else if failure, ok := errors.AsType[*pgconn.PgError](err); !ok || failure.Code != "42P07" {
		t.Fatal("unexpected duplicate-index failure", err)
	}
}
