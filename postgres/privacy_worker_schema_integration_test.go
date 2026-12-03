//go:build integration

package postgres

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	migrationdb "github.com/faustbrian/go-migrations/v3/postgres"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/stdlib"
)

// Selecting a prefix lets the real runner commit the additive step before the
// separate validation step, as a consumer would during an expand rollout.
type privacyWorkerIntegrationHistory []migrations.Migration

func (s privacyWorkerIntegrationHistory) Load(context.Context) ([]migrations.Migration, error) {
	return append([]migrations.Migration(nil), s...), nil
}

func TestPrivacyWorkerSchemaPopulatedForwardUpgrade(t *testing.T) {
	ctx, db := newPrivacyWorkerSchemaDatabase(t)
	backend, err := migrationdb.New(db)
	if err != nil {
		t.Fatal("migration backend", err)
	}
	apply := func(source migrations.Source) {
		t.Helper()
		runner, err := migrations.NewRunner(source, backend)
		if err != nil {
			t.Fatal("migration runner", err)
		}
		if _, err := runner.Up(ctx); err != nil {
			t.Fatal("apply forward migration history", err)
		}
	}
	base := PrivacyExportJobMigrationSource{
		Base: PrivacyExportMigrationSource{
			Base: StatusMigrationSource{Base: MigrationSource{}, Version: 10}, Version: 11,
		}, Version: 12,
	}
	apply(base)
	if _, err := db.ExecContext(ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version,authority_version)
VALUES('worker-schema','owner','active',3,4),('legacy','imported','banned',18446744073709551615,18446744073709551615)`); err != nil {
		t.Fatal("populate predecessor identities", err)
	}

	nextID := uint64(0)
	jobIdentity := func() (string, uint64) {
		nextID++
		var value [16]byte
		binary.BigEndian.PutUint64(value[8:], nextID)
		return base64.RawURLEncoding.EncodeToString(value[:]), nextID
	}
	// This is the existing producer's column list, deliberately unaware of any
	// worker fields. The fixture establishes storage compatibility, not authority.
	insertOldProducer := func(status string) {
		t.Helper()
		id, epoch := jobIdentity()
		if _, err := db.ExecContext(ctx, `INSERT INTO identity.privacy_export_jobs(
tenant_id,user_id,export_id,command_id,privacy_epoch,status,requested_at,snapshot_digest,receipt)
VALUES('worker-schema','owner',$1,$1,$2,$3,'2026-03-04 08:00:00+00',decode(repeat('01',32),'hex'),decode('aabb','hex'))`, id, epoch, status); err != nil {
			t.Fatal("predecessor producer insert", err)
		}
	}
	for _, status := range []string{"queued", "failed", "cancelled", "expired"} {
		insertOldProducer(status)
	}
	legacyJobs := func() string {
		t.Helper()
		var snapshot string
		if err := db.QueryRowContext(ctx, `SELECT jsonb_agg(
to_jsonb(j)-'worker_claim_id'-'worker_generation'-'worker_lease_until'-'worker_deadline' ORDER BY privacy_epoch)::text
FROM identity.privacy_export_jobs j WHERE privacy_epoch<=4`).Scan(&snapshot); err != nil {
			t.Fatal("read predecessor job fields", err)
		}
		return snapshot
	}
	users := func() string {
		t.Helper()
		var snapshot string
		if err := db.QueryRowContext(ctx, `SELECT jsonb_agg(to_jsonb(u) ORDER BY tenant_id,user_id)::text FROM identity.users u`).Scan(&snapshot); err != nil {
			t.Fatal("read predecessor identities", err)
		}
		return snapshot
	}
	jobsBefore, usersBefore := legacyJobs(), users()
	jobFileNode := func() int64 {
		t.Helper()
		var node int64
		if err := db.QueryRowContext(ctx, `SELECT pg_relation_filenode('identity.privacy_export_jobs'::regclass)::bigint`).Scan(&node); err != nil || node <= 0 {
			t.Fatal("read populated job table physical identity", err)
		}
		return node
	}
	physicalBefore := jobFileNode()
	source := PrivacyExportWorkerMigrationSource{Base: base, Version: 13, ValidationVersion: 14}
	history, err := source.Load(ctx)
	if err != nil || len(history) < 2 {
		t.Fatal("load additive and validation migrations", err)
	}
	apply(privacyWorkerIntegrationHistory(history[:len(history)-1]))
	if jobFileNode() != physicalBefore {
		t.Fatal("worker expansion rewrote the populated job table under the exclusive lock")
	}

	assertPreserved := func() {
		t.Helper()
		if legacyJobs() != jobsBefore || users() != usersBefore {
			t.Fatal("worker opt-in rewrote predecessor job or identity fields")
		}
		var untouched int
		if err := db.QueryRowContext(ctx, `SELECT count(*) FROM identity.privacy_export_jobs
WHERE privacy_epoch<=4 AND worker_claim_id IS NULL AND worker_generation IS NULL
AND worker_lease_until IS NULL AND worker_deadline IS NULL`).Scan(&untouched); err != nil || untouched != 4 {
			t.Fatal("upgrade manufactured custody for a predecessor job", err)
		}
	}
	assertPreserved()
	var nullableColumns int
	var plainGeneration bool
	if err := db.QueryRowContext(ctx, `SELECT count(*),bool_or(attname='worker_generation' AND atttypid='numeric'::regtype)
FROM pg_attribute WHERE attrelid='identity.privacy_export_jobs'::regclass AND NOT attnotnull
AND attname IN ('worker_claim_id','worker_generation','worker_lease_until','worker_deadline')`).Scan(&nullableColumns, &plainGeneration); err != nil || nullableColumns != 4 || !plainGeneration {
		t.Fatal("worker custody columns must be nullable with plain numeric generation", err)
	}
	assertValidation := func(wantPending bool) {
		t.Helper()
		var pending bool
		if err := db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM pg_constraint
WHERE conrelid='identity.privacy_export_jobs'::regclass AND contype='c' AND NOT convalidated)`).Scan(&pending); err != nil || pending != wantPending {
			t.Fatal("constraint validation was not separated from additive installation", err)
		}
	}
	assertValidation(true)

	claim := base64.RawURLEncoding.EncodeToString([]byte("worker-claim-001"))
	lease := "2026-03-04 08:01:00+00"
	deadline := "2026-03-04 08:02:00+00"
	insertCustody := func(status string, claimID, generation, leaseUntil, workerDeadline any) (string, error) {
		id, epoch := jobIdentity()
		_, err := db.ExecContext(ctx, `INSERT INTO identity.privacy_export_jobs(
tenant_id,user_id,export_id,command_id,privacy_epoch,status,requested_at,snapshot_digest,receipt,
worker_claim_id,worker_generation,worker_lease_until,worker_deadline)
VALUES('worker-schema','owner',$1,$1,$2,$3,'2026-03-04 08:00:00+00',decode(repeat('01',32),'hex'),decode('aabb','hex'),
$4,$5::numeric,$6::timestamptz,$7::timestamptz)`, id, epoch, status, claimID, generation, leaseUntil, workerDeadline)
		return id, err
	}
	for _, phase := range []string{"additive constraints", "validated constraints"} {
		if phase == "validated constraints" {
			apply(source)
			assertValidation(false)
			assertPreserved()
			if jobFileNode() != physicalBefore {
				t.Fatal("worker constraint validation rewrote the populated job table")
			}
		}
		t.Run(phase, func(t *testing.T) {
			insertOldProducer("queued")
			for _, status := range []string{"running", "ready", "failed", "cancelled", "expired"} {
				if _, err := insertCustody(status, claim, "18446744073709551615", lease, deadline); err != nil {
					t.Fatalf("complete custody rejected for %s: %v", status, err)
				}
			}
			for _, status := range []string{"failed", "cancelled", "expired"} {
				if _, err := insertCustody(status, nil, nil, nil, nil); err != nil {
					t.Fatalf("never-claimed terminal job rejected for %s: %v", status, err)
				}
				id, err := insertCustody("running", claim, "3", lease, deadline)
				if err != nil {
					t.Fatal("claim before terminal transition", err)
				}
				if _, err := db.ExecContext(ctx, `UPDATE identity.privacy_export_jobs SET status=$2 WHERE export_id=$1`, id, status); err != nil {
					t.Fatalf("retained custody rejected on transition to %s: %v", status, err)
				}
				var retained bool
				if err := db.QueryRowContext(ctx, `SELECT worker_claim_id=$2 AND worker_generation=3
AND worker_lease_until=$3::timestamptz AND worker_deadline=$4::timestamptz
FROM identity.privacy_export_jobs WHERE export_id=$1`, id, claim, lease, deadline).Scan(&retained); err != nil || !retained {
					t.Fatalf("transition to %s changed retained custody: %v", status, err)
				}
			}
			if _, err := insertCustody("running", claim, "1", deadline, deadline); err != nil {
				t.Fatal("lease equal to absolute deadline rejected", err)
			}
			id, err := insertCustody("running", claim, "1", "2026-03-04 10:01:00+02", "2026-03-04 10:02:00+02")
			if err != nil {
				t.Fatal("valid equivalent UTC instants rejected", err)
			}
			var utcLease, utcDeadline time.Time
			if err := db.QueryRowContext(ctx, `SELECT worker_lease_until AT TIME ZONE 'UTC',worker_deadline AT TIME ZONE 'UTC'
FROM identity.privacy_export_jobs WHERE export_id=$1`, id).Scan(&utcLease, &utcDeadline); err != nil || !utcLease.Equal(time.Date(2026, 3, 4, 8, 1, 0, 0, time.UTC)) || !utcDeadline.Equal(time.Date(2026, 3, 4, 8, 2, 0, 0, time.UTC)) {
				t.Fatal("custody timestamps did not retain UTC instants", err)
			}

			deny := func(t *testing.T, status string, custody [4]any) {
				t.Helper()
				_, err := insertCustody(status, custody[0], custody[1], custody[2], custody[3])
				var constraint *pgconn.PgError
				if !errors.As(err, &constraint) || constraint.Code != "23514" {
					t.Fatal("invalid custody did not fail its database constraint", err)
				}
			}
			complete := [4]any{claim, "1", lease, deadline}
			for _, status := range []string{"queued", "running", "ready", "failed", "cancelled", "expired"} {
				for mask := 0; mask < 16; mask++ {
					requiresCustody := status == "running" || status == "ready"
					if mask == 0 && !requiresCustody || mask == 15 && status != "queued" {
						continue
					}
					t.Run(fmt.Sprintf("%s custody mask %04b", status, mask), func(t *testing.T) {
						var custody [4]any
						for field := range custody {
							if mask&(1<<field) != 0 {
								custody[field] = complete[field]
							}
						}
						deny(t, status, custody)
					})
				}
			}
			for _, invalid := range []struct {
				name  string
				field int
				value any
			}{
				{"claim too short", 0, claim[:21]},
				{"claim padding", 0, claim + "=="},
				{"claim alphabet", 0, "!" + claim[1:]},
				{"claim noncanonical tail", 0, claim[:21] + "B"},
				{"all-zero claim", 0, base64.RawURLEncoding.EncodeToString(make([]byte, 16))},
				{"zero generation", 1, "0"},
				{"negative generation", 1, "-1"},
				{"fractional generation", 1, "1.5"},
				{"overflow generation", 1, "18446744073709551616"},
				{"infinite lease", 2, "infinity"},
				{"negative infinite lease", 2, "-infinity"},
				{"infinite deadline", 3, "infinity"},
				{"negative infinite deadline", 3, "-infinity"},
				{"lease after deadline", 2, "2026-03-04 08:02:00.000001+00"},
			} {
				t.Run(invalid.name, func(t *testing.T) {
					custody := complete
					custody[invalid.field] = invalid.value
					deny(t, "running", custody)
				})
			}
		})
	}
	apply(source)
	assertPreserved()
}

func newPrivacyWorkerSchemaDatabase(t *testing.T) (context.Context, *sql.DB) {
	t.Helper()
	dsn := os.Getenv("IDENTITY_POSTGRES_TEST_DSN")
	config, err := pgx.ParseConfig(dsn)
	if dsn == "" || err != nil || config.Host != "127.0.0.1" || config.Database != "identity_test" {
		t.Fatal("explicit disposable loopback identity_test database required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)
	admin, err := pgx.ConnectConfig(ctx, config)
	if err != nil {
		t.Fatal("disposable cluster unavailable")
	}
	t.Cleanup(func() {
		cleanup, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		if admin.Close(cleanup) != nil {
			t.Error("administrative connection cleanup failed")
		}
	})
	id, err := identity.NewSubjectID()
	if err != nil {
		t.Fatal("database namespace entropy unavailable")
	}
	name := "privacy_worker_" + string(id)
	quoted := pgx.Identifier{name}.Sanitize()
	if _, err := admin.Exec(ctx, "CREATE DATABASE "+quoted); err != nil {
		t.Fatal("disposable database creation failed", err)
	}
	t.Cleanup(func() {
		cleanup, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		if _, err := admin.Exec(cleanup, "DROP DATABASE "+quoted); err != nil {
			t.Error("disposable database cleanup failed", err)
		}
	})
	config.Database = name
	db := stdlib.OpenDB(*config)
	t.Cleanup(func() {
		if err := db.Close(); err != nil {
			t.Error("fixture database connection cleanup failed", err)
		}
	})
	return ctx, db
}
