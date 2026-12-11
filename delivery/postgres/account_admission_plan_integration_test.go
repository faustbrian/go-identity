//go:build integration

package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
)

func TestDeliveryAccountAdmissionQueryAtScale(t *testing.T) {
	ctx, pool := intentDatabase(t)
	// This optional row shape is owned by postgres/privacy_schema.go's
	// privacyAdmissionSQL; the foundation above supplies the actual user keys
	// and status constraints. Base-schema behavior has separate composition tests.
	if _, err := pool.Exec(ctx, `ALTER TABLE identity.users
 ADD COLUMN privacy_epoch identity.version NOT NULL DEFAULT 1,
 ADD COLUMN privacy_disposition text COLLATE "C" NOT NULL DEFAULT 'idle'
  CHECK(privacy_disposition IN ('idle','anonymization-pending','deletion-pending'));
INSERT INTO identity.users(tenant_id,user_id,status,version,privacy_disposition)
 SELECT 'tenant-dense','user-'||n::text,
 CASE n WHEN 2 THEN 'suspended' WHEN 3 THEN 'banned' WHEN 4 THEN 'anonymized'
  WHEN 5 THEN 'deleted' WHEN 6 THEN 'suspended' WHEN 7 THEN 'banned' ELSE 'active' END,
 1,CASE n WHEN 6 THEN 'anonymization-pending' WHEN 7 THEN 'deletion-pending' ELSE 'idle' END
 FROM generate_series(1,20000) n;
INSERT INTO identity.users(tenant_id,user_id,status,version)
 SELECT 'tenant-sparse','user-'||n::text,'active',1 FROM generate_series(1,100) n;
ANALYZE identity.users`); err != nil {
		t.Fatal("populate analyzed delivery account corpus", err)
	}
	conn, err := pool.Acquire(ctx)
	if err != nil {
		t.Fatal("reserve native admission query connection", err)
	}
	defer conn.Release()
	var engine, columns, indexes string
	var users, dense, sparse, reused int
	if err := conn.QueryRow(ctx, `SELECT version(),
 (SELECT string_agg(column_name||' '||COALESCE(domain_name,udt_name)||' nullable='||is_nullable,
  E'\n' ORDER BY ordinal_position) FROM information_schema.columns
  WHERE table_schema='identity' AND table_name='users'),
 (SELECT string_agg(indexdef,E'\n' ORDER BY indexname) FROM pg_indexes
  WHERE schemaname='identity' AND tablename='users'),
 (SELECT count(*) FROM identity.users),
 (SELECT count(*) FROM identity.users WHERE tenant_id='tenant-dense'),
 (SELECT count(*) FROM identity.users WHERE tenant_id='tenant-sparse'),
 (SELECT count(*) FROM identity.users d JOIN identity.users s USING(user_id)
  WHERE d.tenant_id='tenant-dense' AND s.tenant_id='tenant-sparse')`).Scan(&engine, &columns, &indexes, &users, &dense, &sparse, &reused); err != nil || users != 20100 || dense != 20000 || sparse != 100 || reused != 100 {
		t.Fatal("representative account distribution unavailable", users, dense, sparse, reused, err)
	}
	t.Logf("engine=%s; users=%d dense-tenant=%d sparse-tenant=%d reused-text-user-IDs=%d; columns:\n%s\nindexes:\n%s\nexact SQL=%s", engine, users, dense, sparse, reused, columns, indexes, userDeliveryAdmissionSQL)
	t.Log("New query, no predecessor: one extra account lookup per authenticated, non-no-op delivery persistence operation. Normal unforced planner, analyzed synthetic tenant skew, one reserved native connection, no concurrent writers. Each case owns a rolled-back transaction. One discarded warmup and three actual warm reads; client time includes native transfer, decoding and validation, excludes pool/transaction setup, encoding, EXPLAIN and rollback. This does not measure complete delivery admission, cold-cache cost, contention, commit latency or production performance.")

	for _, target := range []struct {
		name, tenant, user, status, disposition string
	}{
		{"dense-point-hit", "tenant-dense", "user-19000", "active", "idle"},
		{"sparse-point-hit", "tenant-sparse", "user-100", "active", "idle"},
		{"reused-id-dense", "tenant-dense", "user-2", "suspended", "idle"},
		{"reused-id-sparse", "tenant-sparse", "user-2", "active", "idle"},
		{"banned-idle", "tenant-dense", "user-3", "banned", "idle"},
		{"anonymized", "tenant-dense", "user-4", "anonymized", "idle"},
		{"deleted", "tenant-dense", "user-5", "deleted", "idle"},
		{"anonymization-pending", "tenant-dense", "user-6", "suspended", "anonymization-pending"},
		{"deletion-pending", "tenant-dense", "user-7", "banned", "deletion-pending"},
		{"absent-user", "tenant-dense", "user-absent", "", ""},
		{"absent-tenant", "tenant-absent", "user-2", "", ""},
		{"wrong-tenant", "tenant-sparse", "user-19000", "", ""},
	} {
		t.Run(target.name, func(t *testing.T) {
			// Work's closed string binding profile uses TextOID and binary format
			// through ExecParams (postgres/work_values.go), not inferred domain OIDs.
			codecs := pgtype.NewMap()
			oids := []uint32{pgtype.TextOID, pgtype.TextOID}
			formats := []int16{pgtype.BinaryFormatCode, pgtype.BinaryFormatCode}
			values := make([][]byte, 2)
			for i, argument := range []string{target.tenant, target.user} {
				values[i], err = codecs.Encode(oids[i], formats[i], argument, make([]byte, 0))
				if err != nil {
					t.Fatal("encode native string binding", err)
				}
			}
			tx, err := conn.Begin(ctx)
			if err != nil {
				t.Fatal("begin bounded account query probe", err)
			}
			defer func() {
				cleanup, stop := context.WithTimeout(context.Background(), 3*time.Second)
				defer stop()
				if err := tx.Rollback(cleanup); err != nil {
					t.Error("release account query locks", err)
				}
			}()
			if _, err := tx.Exec(ctx, `SET LOCAL statement_timeout='2s'; SET LOCAL lock_timeout='250ms'`); err != nil {
				t.Fatal("bound account query probe", err)
			}
			native := tx.Conn().PgConn()
			var samples []time.Duration
			for sample := 0; sample <= 3; sample++ {
				started := time.Now()
				rows := pgx.RowsFromResultReader(codecs, native.ExecParams(ctx, userDeliveryAdmissionSQL, values, oids, formats, nil))
				count := 0
				for rows.Next() {
					var status, disposition string
					if err := rows.Scan(&status, &disposition); err != nil || status != target.status || disposition != target.disposition {
						rows.Close()
						t.Fatal("scoped account status/privacy projection changed", status, disposition, err)
					}
					count++
				}
				queryErr := rows.Err()
				rows.Close()
				elapsed := time.Since(started)
				wantRows := 0
				if target.status != "" {
					wantRows = 1
				}
				if queryErr != nil || count != wantRows {
					t.Fatal("account query changed scoped row count", count, wantRows, queryErr)
				}
				if sample != 0 {
					samples = append(samples, elapsed)
				}
			}
			rows := pgx.RowsFromResultReader(codecs, native.ExecParams(ctx, "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) "+userDeliveryAdmissionSQL, values, oids, formats, nil))
			wire, err := pgx.CollectOneRow(rows, pgx.RowTo[[]byte])
			if err != nil {
				t.Fatal("collect exact native account query plan", err)
			}
			var plans []deliveryAccountAdmissionPlan
			if err := json.Unmarshal(wire, &plans); err != nil || len(plans) != 1 {
				t.Fatal("invalid account query plan", err)
			}
			plan := plans[0]
			wantRows := 0.0
			if target.status != "" {
				wantRows = 1
			}
			if plan.Plan.NodeType != "LockRows" || plan.Plan.ActualRows != wantRows || plan.Plan.ActualLoops != 1 || len(plan.Plan.Plans) != 1 {
				t.Fatalf("account lookup lost its row-locking point-read plan: %s", wire)
			}
			seek := plan.Plan.Plans[0]
			if seek.NodeType != "Index Scan" || seek.IndexName != "users_pkey" || !strings.Contains(seek.IndexCond, "tenant_id") || !strings.Contains(seek.IndexCond, "user_id") || len(seek.Plans) != 0 || seek.ActualLoops != 1 || seek.ActualRows != wantRows || seek.RowsRemovedByFilter != 0 || seek.RowsRemovedByIndexRecheck != 0 {
				t.Fatalf("account lookup examined more than the exact tenant/user key: %s", wire)
			}
			// Root counters already include their child; adding both would
			// double-count the index/heap work of this single locked account.
			blocks := plan.Plan.SharedHitBlocks + plan.Plan.SharedReadBlocks
			if blocks > 12 {
				t.Fatalf("one account lookup touched %g shared blocks, want at most 12: %s", blocks, wire)
			}
			t.Logf("synthetic args=%q,%q; Go bindings=string,string; OIDs=%v binary formats=%v; actual warm client samples=%v; server instrumented execution=%gms; returned=%g examined=%g loops=%g; root shared blocks=%g; plan=%s", target.tenant, target.user, oids, formats, samples, plan.ExecutionTime, plan.Plan.ActualRows, seek.ActualRows+seek.RowsRemovedByFilter+seek.RowsRemovedByIndexRecheck, seek.ActualLoops, blocks, wire)
		})
	}
}

func TestDeliveryAccountAdmissionSerializesPrivacyLifecycle(t *testing.T) {
	ctx, pool := intentDatabase(t)
	if _, err := pool.Exec(ctx, `ALTER TABLE identity.users
 ADD COLUMN privacy_epoch identity.version NOT NULL DEFAULT 1,
 ADD COLUMN privacy_disposition text COLLATE "C" NOT NULL DEFAULT 'idle'
  CHECK(privacy_disposition IN ('idle','anonymization-pending','deletion-pending'));
INSERT INTO identity.users(tenant_id,user_id,status,version)
 VALUES('tenant-a','user-a','active',1),('tenant-a','user-neighbor','active',1)`); err != nil {
		t.Fatal("seed ordinary privacy lifecycle accounts", err)
	}
	read := func(tx pgx.Tx, wantStatus, wantDisposition string) {
		t.Helper()
		codecs := pgtype.NewMap()
		oids := []uint32{pgtype.TextOID, pgtype.TextOID}
		formats := []int16{pgtype.BinaryFormatCode, pgtype.BinaryFormatCode}
		values := make([][]byte, 2)
		for i, argument := range []string{"tenant-a", "user-a"} {
			var err error
			values[i], err = codecs.Encode(oids[i], formats[i], argument, make([]byte, 0))
			if err != nil {
				t.Fatal("encode native account read", err)
			}
		}
		rows := pgx.RowsFromResultReader(codecs, tx.Conn().PgConn().ExecParams(ctx, userDeliveryAdmissionSQL, values, oids, formats, nil))
		defer rows.Close()
		if !rows.Next() {
			t.Fatal("account read returned no lifecycle row", rows.Err())
		}
		var status, disposition string
		if err := rows.Scan(&status, &disposition); err != nil || status != wantStatus || disposition != wantDisposition {
			t.Fatal("account read returned a different lifecycle", status, disposition, err)
		}
		if rows.Next() || rows.Err() != nil {
			t.Fatal("account read did not return exactly one lifecycle row", rows.Err())
		}
	}
	accountRead := beginIntentTestTransaction(t, ctx, pool)
	read(accountRead, "active", "idle")
	lifecycleBlocked := beginIntentTestTransaction(t, ctx, pool)
	var lockedUser string
	err := lifecycleBlocked.QueryRow(ctx, `SELECT user_id FROM identity.users
 WHERE tenant_id=$1 AND user_id=$2 FOR UPDATE NOWAIT`, "tenant-a", "user-a").Scan(&lockedUser)
	var lockFailure *pgconn.PgError
	if !errors.As(err, &lockFailure) || lockFailure.Code != "55P03" {
		t.Fatal("lifecycle update lock did not wait behind account admission", err)
	}
	if err := lifecycleBlocked.Rollback(ctx); err != nil {
		t.Fatal("release failed lifecycle lock transaction", err)
	}
	neighbor := beginIntentTestTransaction(t, ctx, pool)
	if err := neighbor.QueryRow(ctx, `SELECT user_id FROM identity.users
 WHERE tenant_id=$1 AND user_id=$2 FOR UPDATE NOWAIT`, "tenant-a", "user-neighbor").Scan(&lockedUser); err != nil || lockedUser != "user-neighbor" {
		t.Fatal("account admission locked an unrelated account", err)
	}
	if err := neighbor.Commit(ctx); err != nil {
		t.Fatal("commit neighboring account transaction", err)
	}
	if err := accountRead.Rollback(ctx); err != nil {
		t.Fatal("release account admission lock", err)
	}
	lifecycle := beginIntentTestTransaction(t, ctx, pool)
	if _, err := lifecycle.Exec(ctx, `SET LOCAL statement_timeout='2s'; SET LOCAL lock_timeout='250ms'`); err != nil {
		t.Fatal("bound ordinary privacy lifecycle write", err)
	}
	updated, err := lifecycle.Exec(ctx, `UPDATE identity.users SET status='suspended',version=version+1,
 privacy_disposition='anonymization-pending' WHERE tenant_id=$1 AND user_id=$2`, "tenant-a", "user-a")
	if err != nil || updated.RowsAffected() != 1 {
		t.Fatal("advance account lifecycle after admission released its lock", err)
	}
	if err := lifecycle.Commit(ctx); err != nil {
		t.Fatal("commit ordinary privacy lifecycle write", err)
	}
	afterLifecycle := beginIntentTestTransaction(t, ctx, pool)
	read(afterLifecycle, "suspended", "anonymization-pending")
	if err := afterLifecycle.Rollback(ctx); err != nil {
		t.Fatal("release post-lifecycle account read", err)
	}
}

type deliveryAccountAdmissionPlan struct {
	Plan          deliveryAccountAdmissionPlanNode `json:"Plan"`
	ExecutionTime float64                          `json:"Execution Time"`
}

type deliveryAccountAdmissionPlanNode struct {
	NodeType                  string                             `json:"Node Type"`
	IndexName                 string                             `json:"Index Name"`
	IndexCond                 string                             `json:"Index Cond"`
	ActualRows                float64                            `json:"Actual Rows"`
	ActualLoops               float64                            `json:"Actual Loops"`
	RowsRemovedByFilter       float64                            `json:"Rows Removed by Filter"`
	RowsRemovedByIndexRecheck float64                            `json:"Rows Removed by Index Recheck"`
	SharedHitBlocks           float64                            `json:"Shared Hit Blocks"`
	SharedReadBlocks          float64                            `json:"Shared Read Blocks"`
	Plans                     []deliveryAccountAdmissionPlanNode `json:"Plans"`
}
