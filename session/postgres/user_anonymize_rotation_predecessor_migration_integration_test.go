//go:build integration

package postgres

import (
	"context"
	"database/sql"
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

func TestUserAnonymizeRotationPredecessorMigrationNativePopulatedCompatibility(t *testing.T) {
	for _, inconsistent := range []bool{false, true} {
		name := "canonical retained predecessors"
		if inconsistent {
			name = "inconsistent historical duplicates"
		}
		t.Run(name, func(t *testing.T) {
			ctx, db, history := rotationPredecessorMigrationDatabase(t)
			const duplicate = `INSERT INTO session_store.retired_tokens(tenant_id,digest_version,digest,user_id,session_id,family_id,before_version,command_id,expires_at)
 SELECT tenant_id,digest_version,decode(repeat('99',32),'hex'),user_id,session_id,family_id,before_version,command_id,expires_at
 FROM session_store.retired_tokens WHERE tenant_id='tenant-a' AND command_id=decode(repeat('01',16),'hex')`
			if inconsistent {
				if _, err := db.ExecContext(ctx, duplicate); err != nil {
					t.Fatal("original schema must admit the inconsistent historical fixture", err)
				}
			}
			type retainedState struct {
				rows, rotations string
				file            uint32
				bytes           int64
			}
			snapshot := func() retainedState {
				t.Helper()
				var state retainedState
				if err := db.QueryRowContext(ctx, `SELECT
 (SELECT jsonb_agg(to_jsonb(t)||jsonb_build_object('tuple',t.ctid::text,'transaction',t.xmin::text) ORDER BY tenant_id,digest_version,digest)::text FROM session_store.retired_tokens t),
 (SELECT jsonb_agg(to_jsonb(r) ORDER BY tenant_id,command_id)::text FROM session_store.session_rotations r),
 pg_relation_filenode('session_store.retired_tokens'::regclass),pg_relation_size('session_store.retired_tokens'::regclass)`).Scan(&state.rows, &state.rotations, &state.file, &state.bytes); err != nil {
					t.Fatal("read unchanged predecessor and rotation evidence", err)
				}
				return state
			}
			before := snapshot()
			source := UserAnonymizeRotationPredecessorMigrationSource{Schema: "session_store", Version: 170}
			steps, err := source.Load(ctx)
			if err != nil || len(steps) != 1 {
				t.Fatal("load unique predecessor suffix", err)
			}
			original := slices.Clone(history)
			history = append(history, steps...)
			backend, err := migrationdb.New(db)
			if err != nil {
				t.Fatal(err)
			}
			runner, err := migrations.NewRunner(history, backend)
			if err != nil {
				t.Fatal(err)
			}
			_, err = runner.Up(ctx)
			if inconsistent {
				if err == nil {
					t.Fatal("ambiguous original predecessors must fail native index installation", err)
				}
				// The native runner redacts driver failures. Its failed apply and
				// the physical invalid index establish the installation boundary;
				// raw writes below separately prove the exact unique violation.
				var invalid bool
				if err := db.QueryRowContext(ctx, `SELECT NOT i.indisvalid AND i.indisunique
 FROM pg_index i WHERE i.indexrelid='session_store.retired_tokens_rotation_command'::regclass`).Scan(&invalid); err != nil || !invalid {
					t.Fatal("failed concurrent unique build must remain visibly invalid", invalid, err)
				}
			} else {
				if err != nil {
					t.Fatal("apply unique predecessor native migration suffix", err)
				}
				var valid, ready, unique, plain, complete bool
				var keys, attributes int
				var method, columns string
				if err := db.QueryRowContext(ctx, `SELECT i.indisvalid,i.indisready,i.indisunique,i.indexprs IS NULL,i.indpred IS NULL,
 i.indnkeyatts,i.indnatts,am.amname,
 (SELECT string_agg(a.attname,',' ORDER BY k.ordinality)
  FROM unnest(i.indkey) WITH ORDINALITY AS k(attnum,ordinality)
  JOIN pg_attribute a ON a.attrelid=i.indrelid AND a.attnum=k.attnum)
 FROM pg_index i JOIN pg_class x ON x.oid=i.indexrelid JOIN pg_am am ON am.oid=x.relam
 WHERE i.indexrelid='session_store.retired_tokens_rotation_command'::regclass
 AND i.indrelid='session_store.retired_tokens'::regclass`).Scan(&valid, &ready, &unique, &plain, &complete, &keys, &attributes, &method, &columns); err != nil ||
					!valid || !ready || !unique || !plain || !complete || keys != 2 || attributes != 2 || method != "btree" || columns != "tenant_id,command_id" {
					t.Fatal("populated predecessor index must be valid, ready and unique on exactly tenant/command", err)
				}
				if _, err := runner.Up(ctx); err != nil {
					t.Fatal("replay complete immutable native predecessor history", err)
				}
			}
			if after := snapshot(); after != before || !slices.Equal(history[:len(original)], original) {
				t.Fatal("index installation or failure changed retained rows, tuple identities, heap or original history")
			}
			if !inconsistent {
				_, err := db.ExecContext(ctx, duplicate)
				failure, ok := errors.AsType[*pgconn.PgError](err)
				if !ok || failure.Code != "23505" || failure.ConstraintName != "retired_tokens_rotation_command" {
					t.Fatal("a second predecessor for one tenant/rotation command must fail its unique index", err)
				}
			}
			_, err = db.ExecContext(ctx, steps[0].UpSQL())
			failure, ok := errors.AsType[*pgconn.PgError](err)
			if !ok || failure.Code != "42P07" {
				t.Fatal("existing valid or invalid predecessor index must never be silently adopted", err)
			}
		})
	}
}

func rotationPredecessorMigrationDatabase(t *testing.T) (context.Context, *sql.DB, fixtureSource) {
	t.Helper()
	dsn := os.Getenv("IDENTITY_POSTGRES_TEST_DSN")
	config, err := pgx.ParseConfig(dsn)
	if dsn == "" || err != nil || config.Host != "127.0.0.1" || config.Database != "identity_test" {
		t.Fatal("explicit disposable loopback identity_test required")
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	t.Cleanup(cancel)
	admin, err := pgx.ConnectConfig(ctx, config)
	if err != nil {
		t.Fatal("isolated cluster unavailable")
	}
	t.Cleanup(func() { admin.Close(context.Background()) })
	id, err := identity.NewSubjectID()
	if err != nil {
		t.Fatal(err)
	}
	quoted := pgx.Identifier{"rotation_predecessor_" + string(id)}.Sanitize()
	if _, err := admin.Exec(ctx, "CREATE DATABASE "+quoted); err != nil {
		t.Fatal("create isolated database", err)
	}
	t.Cleanup(func() {
		cleanup, stop := context.WithTimeout(context.Background(), 3*time.Second)
		defer stop()
		if _, err := admin.Exec(cleanup, "DROP DATABASE "+quoted); err != nil {
			t.Error("database cleanup", err)
		}
	})
	config.Database = "rotation_predecessor_" + string(id)
	db := stdlib.OpenDB(*config)
	t.Cleanup(func() { db.Close() })
	var history fixtureSource
	for _, source := range []migrations.Source{kernel.MigrationSource{}, MigrationSource{Schema: "session_store", Version: 20}, RotationMigrationSource{Schema: "session_store", Version: 31}} {
		steps, err := source.Load(ctx)
		if err != nil {
			t.Fatal("load original native history", err)
		}
		history = append(history, steps...)
	}
	backend, err := migrationdb.New(db)
	if err != nil {
		t.Fatal(err)
	}
	runner, err := migrations.NewRunner(history, backend)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := runner.Up(ctx); err != nil {
		t.Fatal("install unchanged original native history", err)
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version)
 VALUES('tenant-a','subject','active',1),('tenant-b','subject','active',1);
 INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 SELECT decode(repeat(seed,16),'hex'),tenant,'identity.session.refresh',decode(repeat('01',32),'hex'),1,decode('a0','hex')
 FROM (VALUES('01','tenant-a'),('02','tenant-a'),('03','tenant-b')) v(seed,tenant);
 INSERT INTO identity.commands(command_id,tenant_id,purpose)
 SELECT command_id,tenant_id,purpose FROM identity.identity_command_id_claims;
 INSERT INTO session_store.session_rotations(tenant_id,command_id,purpose,user_id,session_id,family_id,before_version,after_version,
 binding_digest,source_digest,successor_digest,intent_digest,source_record,successor_record)
 SELECT tenant,decode(repeat(seed,16),'hex'),'identity.session.refresh','subject','session-'||seed,'family-'||seed,1,2,
 decode(repeat('01',32),'hex'),decode(repeat('02',32),'hex'),decode(repeat('03',32),'hex'),decode(repeat('04',32),'hex'),
 '{"retained":"source"}'::jsonb,'{"retained":"successor"}'::jsonb
 FROM (VALUES('01','tenant-a'),('02','tenant-a'),('03','tenant-b')) v(seed,tenant);
 INSERT INTO session_store.token_claims(tenant_id,digest_version,digest,session_id,retired)
 SELECT tenant,1,decode(repeat(seed,32),'hex'),session,true
 FROM (VALUES('tenant-a','01','session-01'),('tenant-a','02','session-02'),('tenant-b','03','session-03'),('tenant-a','99','session-01')) v(tenant,seed,session);
 INSERT INTO session_store.retired_tokens(tenant_id,digest_version,digest,user_id,session_id,family_id,before_version,command_id,expires_at)
 SELECT tenant,1,decode(repeat(seed,32),'hex'),'subject','session-'||seed,'family-'||seed,1,decode(repeat(seed,16),'hex'),
 '2026-12-07T00:00:00.000000000Z'
 FROM (VALUES('01','tenant-a'),('02','tenant-a'),('03','tenant-b')) v(seed,tenant)`); err != nil {
		t.Fatal("populate synthetic canonical predecessors and retained rotations", err)
	}
	return ctx, db, history
}
