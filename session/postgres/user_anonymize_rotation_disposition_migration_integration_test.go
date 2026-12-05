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

func TestUserAnonymizeRotationDispositionMigrationNativePopulatedStagedRollout(t *testing.T) {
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
	name := "rotation_disposition_" + string(id)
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
	appendHistory(RotationMigrationSource{Schema: "session_store", Version: 31})
	appendHistory(UserAnonymizeRotationSubjectMigrationSource{Schema: "session_store", Version: 170})
	original := slices.Clone(history)
	apply()
	if _, err := db.ExecContext(ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version) VALUES('tenant-a','subject','active',1);
INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 SELECT decode(repeat(seed,16),'hex'),'tenant-a','identity.session.refresh',decode(repeat('01',32),'hex'),1,decode('a0','hex')
 FROM (VALUES('01'),('02'),('03')) v(seed);
INSERT INTO identity.commands(command_id,tenant_id,purpose)
 SELECT command_id,tenant_id,purpose FROM identity.identity_command_id_claims`); err != nil {
		t.Fatal("populate unchanged native command history", err)
	}
	const oldFormatInsert = `INSERT INTO session_store.session_rotations(tenant_id,command_id,purpose,user_id,session_id,family_id,before_version,after_version,
 binding_digest,source_digest,successor_digest,intent_digest,source_record,successor_record)
 VALUES('tenant-a',decode(repeat($1,16),'hex'),'identity.session.refresh','subject','session-'||$1,'family-'||$1,1,2,
 decode(repeat('01',32),'hex'),decode(repeat('02',32),'hex'),decode(repeat('03',32),'hex'),
 decode(repeat('05',32),'hex'),'{"retained":"source"}'::jsonb,'{"retained":"successor"}'::jsonb)`
	if _, err := db.ExecContext(ctx, oldFormatInsert, "01"); err != nil {
		t.Fatal("write original retained rotation format", err)
	}
	const originalSnapshot = `SELECT
 (to_jsonb(u)-'disposal_cascade_id'-'disposal_generation'-'source_family_version')::text,
 md5(source_record::text),md5(successor_record::text),ctid::text,xmin::text,
 pg_relation_filenode('session_store.session_rotations'::regclass),
 pg_relation_size('session_store.session_rotations'::regclass)
 FROM session_store.session_rotations u WHERE command_id=decode(repeat('01',16),'hex')`
	type retainedSnapshot struct {
		row, source, successor, tuple, transaction string
		file                                       uint32
		bytes                                      int64
	}
	snapshot := func() retainedSnapshot {
		t.Helper()
		var value retainedSnapshot
		if err := db.QueryRowContext(ctx, originalSnapshot).Scan(&value.row, &value.source, &value.successor, &value.tuple, &value.transaction, &value.file, &value.bytes); err != nil {
			t.Fatal("read unchanged retained rotation", err)
		}
		return value
	}
	before := snapshot()
	source := UserAnonymizeRotationDispositionMigrationSource{Schema: "session_store", Version: 171, ValidationVersion: 172}
	steps, err := source.Load(ctx)
	if err != nil || len(steps) != 2 {
		t.Fatal("load disposition suffix", err)
	}
	history = append(history, steps[0])
	if !slices.Equal(history[:len(original)], original) {
		t.Fatal("disposition changed installed history")
	}
	apply()
	if after := snapshot(); after != before {
		t.Fatal("expand rewrote original row bytes, hashes or heap", before, after)
	}
	var validated bool
	if err := db.QueryRowContext(ctx, `SELECT convalidated FROM pg_constraint
 WHERE conrelid='session_store.session_rotations'::regclass AND conname='session_rotations_snapshot_disposition'`).Scan(&validated); err != nil || validated {
		t.Fatal("expand must enforce new writes without scanning old rows", validated, err)
	}
	var markerMetadata bool
	if err := db.QueryRowContext(ctx, `SELECT
 (SELECT NOT a.attnotnull AND a.atthasdef=false AND a.atttypid='text'::regtype AND c.collname='C'
  FROM pg_attribute a JOIN pg_collation c ON c.oid=a.attcollation
  WHERE a.attrelid='session_store.session_rotations'::regclass AND a.attname='disposal_cascade_id')
 AND (SELECT NOT attnotnull AND atthasdef=false AND atttypid='numeric'::regtype
  FROM pg_attribute WHERE attrelid='session_store.session_rotations'::regclass AND attname='disposal_generation')
 AND (SELECT NOT attnotnull AND atthasdef=false AND atttypid='numeric'::regtype
  FROM pg_attribute WHERE attrelid='session_store.session_rotations'::regclass AND attname='source_family_version')
 AND (SELECT bool_and(NOT attnotnull) FROM pg_attribute
  WHERE attrelid='session_store.session_rotations'::regclass AND attname IN('source_record','successor_record'))`).Scan(&markerMetadata); err != nil || !markerMetadata {
		t.Fatal("disposition columns must be nullable, default-free base types to avoid a constrained-domain heap rewrite", markerMetadata, err)
	}
	if _, err := db.ExecContext(ctx, oldFormatInsert, "02"); err != nil {
		t.Fatal("old-format writes must remain available before validation", err)
	}
	assertRejected := func(name, assignment string) {
		t.Helper()
		_, err := db.ExecContext(ctx, "UPDATE session_store.session_rotations SET "+assignment+" WHERE command_id=decode(repeat('02',16),'hex')")
		failure, ok := errors.AsType[*pgconn.PgError](err)
		if !ok || failure.Code != "23514" {
			t.Fatal("invalid snapshot disposition must fail its constraint", name, err)
		}
	}
	for name, assignment := range map[string]string{
		"missing source":       "source_record=NULL",
		"missing successor":    "successor_record=NULL",
		"missing both":         "source_record=NULL,successor_record=NULL",
		"cascade only":         "disposal_cascade_id='AAAAAAAAAAAAAAAAAAAAAQ'",
		"generation only":      "disposal_generation=1",
		"family version only":  "source_family_version=1",
		"markers with records": "disposal_cascade_id='AAAAAAAAAAAAAAAAAAAAAQ',disposal_generation=1,source_family_version=1",
		"missing generation":   "source_record=NULL,successor_record=NULL,disposal_cascade_id='AAAAAAAAAAAAAAAAAAAAAQ',source_family_version=1",
		"missing cascade":      "source_record=NULL,successor_record=NULL,disposal_generation=1,source_family_version=1",
		"missing family":       "source_record=NULL,successor_record=NULL,disposal_cascade_id='AAAAAAAAAAAAAAAAAAAAAQ',disposal_generation=1",
		"malformed cascade":    "source_record=NULL,successor_record=NULL,disposal_cascade_id='not-canonical',disposal_generation=1,source_family_version=1",
		"cascade alphabet":     "source_record=NULL,successor_record=NULL,disposal_cascade_id='AAAAAAAAAAAAAAAAAAAAA!',disposal_generation=1,source_family_version=1",
		"JSON null":            "source_record='null'::jsonb",
		"JSON array":           "successor_record='[]'::jsonb",
		"oversized object":     "source_record=jsonb_build_object('retained',repeat('x',32768))",
	} {
		assertRejected(name, assignment)
	}
	const disposedPair = "source_record=NULL,successor_record=NULL,disposal_cascade_id='AAAAAAAAAAAAAAAAAAAAAQ',"
	for _, value := range []string{"0", "-1", "1.5", "1.0", "18446744073709551616", "'NaN'", "'Infinity'", "'-Infinity'"} {
		assertRejected("invalid generation "+value, disposedPair+"source_family_version=1,disposal_generation="+value)
	}
	for _, value := range []string{"0", "-1", "1.5", "1.0", "18446744073709551615", "18446744073709551616", "'NaN'", "'Infinity'", "'-Infinity'"} {
		assertRejected("invalid source family version "+value, disposedPair+"disposal_generation=1,source_family_version="+value)
	}
	const immutableEvidence = `SELECT (to_jsonb(u)-'source_record'-'successor_record'-'disposal_cascade_id'-'disposal_generation'-'source_family_version')::text
 FROM session_store.session_rotations u WHERE command_id=decode(repeat('02',16),'hex')`
	var evidenceBefore, evidenceAfter string
	if err := db.QueryRowContext(ctx, immutableEvidence).Scan(&evidenceBefore); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `UPDATE session_store.session_rotations
 SET source_record=NULL,successor_record=NULL,disposal_cascade_id='AAAAAAAAAAAAAAAAAAAAAQ',disposal_generation=18446744073709551615,source_family_version=18446744073709551614
 WHERE command_id=decode(repeat('02',16),'hex')`); err != nil {
		t.Fatal("allow explicit atomic snapshot disposal without new foreign-key authority", err)
	}
	if err := db.QueryRowContext(ctx, immutableEvidence).Scan(&evidenceAfter); err != nil || evidenceAfter != evidenceBefore {
		t.Fatal("snapshot disposal changed existing rotation evidence or digests", err)
	}
	var disposed bool
	if err := db.QueryRowContext(ctx, `SELECT source_record IS NULL AND successor_record IS NULL
 AND disposal_cascade_id='AAAAAAAAAAAAAAAAAAAAAQ' AND disposal_generation=18446744073709551615
 AND source_family_version=18446744073709551614
 FROM session_store.session_rotations WHERE command_id=decode(repeat('02',16),'hex')`).Scan(&disposed); err != nil || !disposed {
		t.Fatal("atomic disposition was not stored exactly", disposed, err)
	}
	assertRejected("torn restore", "source_record='{}'::jsonb")
	assertRejected("clear marker", "disposal_cascade_id=NULL")
	assertRejected("clear source family version", "source_family_version=NULL")
	beforeValidation := snapshot()
	history = append(history, steps[1])
	runner := apply()
	if err := db.QueryRowContext(ctx, `SELECT count(*)=1 AND bool_and(contype='c' AND convalidated
 AND COALESCE((to_jsonb(c)->>'conenforced')::boolean,true)) FROM pg_constraint c
 WHERE conrelid='session_store.session_rotations'::regclass AND conname='session_rotations_snapshot_disposition'`).Scan(&validated); err != nil || !validated {
		t.Fatal("separate validation must accept intact and explicitly disposed populations", validated, err)
	}
	if after := snapshot(); after != beforeValidation {
		t.Fatal("validation rewrote existing row bytes, hashes or heap", beforeValidation, after)
	}
	if _, err := db.ExecContext(ctx, oldFormatInsert, "03"); err != nil {
		t.Fatal("old-format writes must remain available after validation", err)
	}
	if _, err := db.ExecContext(ctx, `UPDATE session_store.session_rotations
 SET source_record=NULL,successor_record=NULL,disposal_cascade_id='AAAAAAAAAAAAAAAAAAAAAQ',disposal_generation=1,source_family_version=1
 WHERE command_id=decode(repeat('03',16),'hex')`); err != nil {
		t.Fatal("validated constraint must admit minimum positive generation and source family version", err)
	}
	if _, err := runner.Up(ctx); err != nil {
		t.Fatal("replay complete immutable native history", err)
	}
	if !slices.Equal(history[:len(original)], original) {
		t.Fatal("staged rollout changed original canonical migration steps")
	}
}
