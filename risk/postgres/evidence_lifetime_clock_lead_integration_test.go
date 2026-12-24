//go:build integration

package postgres

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// The evidence lifetime CHECKs compare a database issued_at with an expiry the
// application clock derived. A record whose expiry is the full two minutes
// after preparation, issued while the database trails the application clock by
// 3s, has a 2m3s lifetime. The original CHECK refuses it; after the staged swap
// it is admitted, and a lifetime beyond identity.MaximumStampLead is still
// refused. Each stage runs against populated tables and is rerun.
func TestEvidenceLifetimeClockLeadIntegration(t *testing.T) {
	dsn := os.Getenv("IDENTITY_RISK_POSTGRES_TEST_DSN")
	cfg, err := pgx.ParseConfig(dsn)
	if dsn == "" || err != nil || cfg.Host != "127.0.0.1" || cfg.Database != "identity_test" {
		t.Fatal("explicit disposable loopback identity_test required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	admin, err := pgx.ConnectConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	id, _ := identity.NewSubjectID()
	name := "risk_lifetime_" + string(id)
	if _, err = admin.Exec(ctx, "CREATE DATABASE "+pgx.Identifier{name}.Sanitize()); err != nil {
		t.Fatal(err)
	}
	pool, err := database.Connect(ctx, database.Config{DSN: dsn, MaxConns: 4, Configure: func(c *database.PoolConfig) error { c.ConnConfig.Database = name; return nil }})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		vetRiskDatabase(t, name)
		cleanup, stop := context.WithTimeout(context.Background(), 3*time.Second)
		defer stop()
		if err := pool.Close(cleanup); err != nil {
			t.Error(err)
		}
		if _, err := admin.Exec(cleanup, "DROP DATABASE "+pgx.Identifier{name}.Sanitize()); err != nil {
			t.Error(err)
		}
		_ = admin.Close(cleanup)
	})
	for _, source := range []migrations.Source{kernel.MigrationSource{}, MigrationSource{Schema: "risk_store", Version: 20}, CaptchaMigrationSource{Schema: "risk_store", Version: 40}} {
		history, err := source.Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range history {
			applyLifetimeStage(t, ctx, pool, m)
		}
	}
	for _, tc := range []struct {
		table  string
		source migrations.Source
		insert func(context.Context, *testing.T, *database.Pool, time.Duration) error
	}{
		{"issued_evidence", IssuedEvidenceClockLeadMigrationSource{Schema: "risk_store", Version: 900}, insertIssuedEvidence},
		{"captcha_issued_evidence", CaptchaIssuedEvidenceClockLeadMigrationSource{Schema: "risk_store", Version: 910}, insertCaptchaIssuedEvidence},
	} {
		t.Run(tc.table, func(t *testing.T) {
			table := "risk_store." + tc.table
			t.Logf("before: %s", lifetimeChecks(t, ctx, pool, table))
			original := evidenceLifetimeSwap(tc.table, "").original
			if n := countChecks(t, ctx, pool, table, original); n != 1 {
				t.Fatalf("installed lifetime CHECK is not %q: %d match", original, n)
			}
			// Old rows, all within the original two minutes.
			for i := range 200 {
				if err := tc.insert(ctx, t, pool, time.Duration(i+1)*500*time.Millisecond); err != nil {
					t.Fatal("seed", err)
				}
			}
			trailing := 2*time.Minute + 3*time.Second
			beyond := 2*time.Minute + identity.MaximumStampLead + time.Microsecond
			refused := func(lifetime time.Duration, stage string) {
				t.Helper()
				var pgErr *pgconn.PgError
				if err := tc.insert(ctx, t, pool, lifetime); !errors.As(err, &pgErr) || pgErr.Code != "23514" {
					t.Fatalf("%s: lifetime %s not refused by a CHECK: %v", stage, lifetime, err)
				}
			}
			admitted := func(lifetime time.Duration, stage string) {
				t.Helper()
				if err := tc.insert(ctx, t, pool, lifetime); err != nil {
					t.Fatalf("%s: lifetime %s refused: %v", stage, lifetime, err)
				}
			}
			refused(trailing, "before the swap")
			admitted(2*time.Minute, "before the swap")
			history, err := tc.source.Load(ctx)
			if err != nil || len(history) != 3 {
				t.Fatal(err)
			}
			expand, validate, cutover := history[0], history[1], history[2]
			if err := runLifetimeStage(ctx, pool, cutover); err == nil {
				t.Fatal("cutover before expand dropped the original")
			}
			for range 2 {
				applyLifetimeStage(t, ctx, pool, expand)
			}
			if present, valid := replacementState(t, ctx, pool, tc.table); !present || valid {
				t.Fatal("expand did not add exactly one NOT VALID replacement", present, valid)
			}
			refused(trailing, "after expand (original still holds)")
			if err := runLifetimeStage(ctx, pool, cutover); err == nil {
				t.Fatal("cutover before validate dropped the original")
			}
			testValidateOnline(t, ctx, pool, tc.table, validate, tc.insert)
			applyLifetimeStage(t, ctx, pool, validate)
			if present, valid := replacementState(t, ctx, pool, tc.table); !present || !valid {
				t.Fatal("validate did not validate the replacement", present, valid)
			}
			refused(trailing, "after validate (original still holds)")
			for range 2 {
				applyLifetimeStage(t, ctx, pool, cutover)
			}
			if n := countChecks(t, ctx, pool, table, original); n != 0 {
				t.Fatal("cutover left the original CHECK", n)
			}
			applyLifetimeStage(t, ctx, pool, expand)
			applyLifetimeStage(t, ctx, pool, validate)
			t.Logf("after: %s", lifetimeChecks(t, ctx, pool, table))
			admitted(trailing, "after cutover")
			admitted(2*time.Minute+identity.MaximumStampLead, "after cutover")
			refused(beyond, "after cutover")
			var rows int
			if err := pool.Raw().QueryRow(ctx, "SELECT count(*) FROM "+table).Scan(&rows); err != nil || rows != 204 {
				t.Fatal("rows", rows, err)
			}
		})
	}
}

// testValidateOnline holds VALIDATE CONSTRAINT open in one transaction and
// shows that it holds only SHARE UPDATE EXCLUSIVE: another session inserts
// into the table under a 500ms lock_timeout while it is open.
func testValidateOnline(t *testing.T, ctx context.Context, pool *database.Pool, table string, validate migrations.Migration, insert func(context.Context, *testing.T, *database.Pool, time.Duration) error) {
	t.Helper()
	tx, err := pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, validate.UpSQL()); err != nil {
		t.Fatal("validate", err)
	}
	var modes string
	if err := tx.QueryRow(ctx, `SELECT string_agg(mode, ',' ORDER BY mode) FROM pg_catalog.pg_locks WHERE pid=pg_catalog.pg_backend_pid() AND locktype='relation' AND relation=pg_catalog.to_regclass($1)`, "risk_store."+table).Scan(&modes); err != nil {
		t.Fatal(err)
	}
	t.Logf("validate holds on %s: %s", table, modes)
	if strings.Contains(modes, "AccessExclusiveLock") || !strings.Contains(modes, "ShareUpdateExclusiveLock") {
		t.Fatal("validate holds a blocking lock", modes)
	}
	conn, err := pool.Raw().Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Release()
	if _, err := conn.Exec(ctx, "SET lock_timeout='500ms'"); err != nil {
		t.Fatal(err)
	}
	if err := insertWith(ctx, conn.Conn(), table, 90*time.Second); err != nil {
		t.Fatal("write blocked while validate was open", err)
	}
	if _, err := conn.Exec(ctx, "RESET lock_timeout"); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
}

func applyLifetimeStage(t *testing.T, ctx context.Context, pool *database.Pool, m migrations.Migration) {
	t.Helper()
	if err := runLifetimeStage(ctx, pool, m); err != nil {
		t.Fatal("stage", m.Name(), err)
	}
}

// runLifetimeStage commits one stage in its own transaction, as the runner does.
func runLifetimeStage(ctx context.Context, pool *database.Pool, m migrations.Migration) error {
	tx, err := pool.Raw().Begin(ctx)
	if err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, m.UpSQL()); err != nil {
		_ = tx.Rollback(ctx)
		return err
	}
	return tx.Commit(ctx)
}

func lifetimeChecks(t *testing.T, ctx context.Context, pool *database.Pool, table string) string {
	t.Helper()
	var defs string
	if err := pool.Raw().QueryRow(ctx, `SELECT string_agg(conname||' '||CASE WHEN convalidated THEN 'VALID' ELSE 'NOT VALID' END||': '||pg_catalog.pg_get_constraintdef(oid), ' | ' ORDER BY conname) FROM pg_catalog.pg_constraint WHERE conrelid=pg_catalog.to_regclass($1) AND contype='c' AND pg_catalog.pg_get_constraintdef(oid) LIKE '%issued_at%'`, table).Scan(&defs); err != nil {
		t.Fatal(err)
	}
	return defs
}

func countChecks(t *testing.T, ctx context.Context, pool *database.Pool, table, def string) int {
	t.Helper()
	var n int
	if err := pool.Raw().QueryRow(ctx, `SELECT count(*) FROM pg_catalog.pg_constraint WHERE conrelid=pg_catalog.to_regclass($1) AND contype='c' AND convalidated AND pg_catalog.pg_get_constraintdef(oid)=$2`, table, def).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func replacementState(t *testing.T, ctx context.Context, pool *database.Pool, table string) (bool, bool) {
	t.Helper()
	var present, valid bool
	if err := pool.Raw().QueryRow(ctx, `SELECT count(*)=1, coalesce(bool_and(convalidated),false) FROM pg_catalog.pg_constraint WHERE conrelid=pg_catalog.to_regclass($1) AND conname=$2`, "risk_store."+table, table+"_lifetime_lead_check").Scan(&present, &valid); err != nil {
		t.Fatal(err)
	}
	return present, valid
}

func insertIssuedEvidence(ctx context.Context, t *testing.T, pool *database.Pool, lifetime time.Duration) error {
	conn, err := pool.Raw().Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Release()
	return insertWith(ctx, conn.Conn(), "issued_evidence", lifetime)
}

func insertCaptchaIssuedEvidence(ctx context.Context, t *testing.T, pool *database.Pool, lifetime time.Duration) error {
	conn, err := pool.Raw().Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Release()
	return insertWith(ctx, conn.Conn(), "captcha_issued_evidence", lifetime)
}

// insertWith writes one evidence row whose expires_at is lifetime after its
// issued_at. Only the CHECKs are under test, so the row skips foreign-key
// triggers with session_replication_role=replica; CHECK constraints still run.
func insertWith(ctx context.Context, conn *pgx.Conn, table string, lifetime time.Duration) error {
	random := func(n int) []byte {
		b := make([]byte, n)
		_, _ = rand.Read(b)
		return b
	}
	tx, err := conn.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, "SET LOCAL session_replication_role=replica"); err != nil {
		return err
	}
	issued := time.Now().UTC().Truncate(time.Microsecond)
	envelope := random(128)
	switch table {
	case "issued_evidence":
		record := "rei1_1_" + base64.RawURLEncoding.EncodeToString(random(32))
		_, err = tx.Exec(ctx, `INSERT INTO risk_store.issued_evidence VALUES('tenant-a',$1,'identity.risk.evaluate',$2,'user-a','phone-password-reset-initiate',1,1,$3,$4,$5,$6,$7,$8,'issued',$9)`, random(16), record, random(32), random(32), random(32), random(32), issued, issued.Add(lifetime), envelope)
	case "captcha_issued_evidence":
		_, err = tx.Exec(ctx, `INSERT INTO risk_store.captcha_issued_evidence(tenant_id,command_id,command_purpose,user_id,anonymous_flow_id,binding_digest,intent_digest,proof_digest,evidence_digest,key_version,hostname,issued_at,expires_at,state,response_envelope) VALUES('tenant-a',$1,'identity.risk.captcha-issue','user-a','',$2,$3,$4,$5,1,'example.com',$6,$7,'issued',$8)`, random(16), random(32), random(32), random(32), random(32), issued, issued.Add(lifetime), envelope)
	}
	if err != nil {
		return err
	}
	return tx.Commit(ctx)
}
