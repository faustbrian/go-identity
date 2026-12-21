//go:build integration && queryperformance

package postgres

import (
	"context"
	"encoding/json"
	"slices"
	"testing"
	"time"
)

// Measure only the new lock query on the existing provider-authority corpus.
// The separate selected native test proves the actual Start/callback outcome.
func TestOneTapProviderAuthorityLockQueryStaysPointBounded(t *testing.T) {
	ctx, pool, authority, _, key := providerAuthorityFixture(t)
	connection, err := pool.Raw().Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Release()
	db := connection.Conn()
	if _, err := db.Exec(ctx, `INSERT INTO `+authority.table+`
 (tenant_id,provider_id,version,profile_version,enabled,previous_version,command_id,command_actor)
 SELECT CASE WHEN n<=24000 THEN $1::text ELSE 'sparse-provider-'||((n-24001)/100)::text END,
 'provider-'||n::text,7,3,true,6,$2,$3 FROM generate_series(1,30000) n`, string(key.TenantID), "AAAAAAAAAAAAAAAAAAAAAQ", string(oneTapStartActor)); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(ctx, `ANALYZE `+authority.table); err != nil {
		t.Fatal(err)
	}
	var engine string
	var total, dense, tenants int
	if err := db.QueryRow(ctx, `SELECT version()`).Scan(&engine); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRow(ctx, `SELECT count(*),count(*) FILTER(WHERE tenant_id=$1),count(DISTINCT tenant_id) FROM `+authority.table, string(key.TenantID)).Scan(&total, &dense, &tenants); err != nil || total != 30000 || dense != 24000 || tenants != 61 {
		t.Fatal("provider corpus differs", total, dense, tenants, err)
	}
	t.Logf("engine=%s; rows=%d dense_tenant_rows=%d sparse_tenants=60 rows_each=100; isolated fixture-owned database, same provider authority owner/schema/corpus; one connection, sequential warm samples, no contention or production-scale claim", engine, total, dense)
	for _, query := range []string{`SELECT column_name||'='||udt_schema||'.'||udt_name FROM information_schema.columns WHERE table_schema='onetap_oauth' AND table_name='provider_authorities' ORDER BY ordinal_position`, `SELECT indexdef FROM pg_indexes WHERE schemaname='onetap_oauth' AND tablename='provider_authorities' ORDER BY indexname`} {
		rows, err := db.Query(ctx, query)
		if err != nil {
			t.Fatal(err)
		}
		for rows.Next() {
			var value string
			if err := rows.Scan(&value); err != nil {
				rows.Close()
				t.Fatal(err)
			}
			t.Log(value)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
	}
	statement := oneTapProviderAuthoritySQL(authority.table)
	t.Logf("actual SQL=%s; all four bindings are Go string -> kernel.Work text OID25/binary; version casts numeric explicitly; incremental one-row shared-lock read, no predecessor query", statement)
	for _, selection := range []struct {
		name, tenant, provider, epoch, profile string
		want                                   int
	}{
		{"dense-hit", string(key.TenantID), "provider-1", "7", "3", 1},
		{"sparse-hit", "sparse-provider-0", "provider-24001", "7", "3", 1},
		{"absent", string(key.TenantID), "missing-provider", "7", "3", 0},
		{"stale-epoch", string(key.TenantID), "provider-1", "6", "3", 0},
	} {
		t.Run(selection.name, func(t *testing.T) {
			args := []any{selection.tenant, selection.provider, selection.epoch, selection.profile}
			var samples []time.Duration
			for sample := range 14 {
				tx, err := db.Begin(ctx)
				if err != nil {
					t.Fatal(err)
				}
				func() {
					defer func() {
						cleanup, stop := context.WithTimeout(context.Background(), time.Second)
						defer stop()
						if err := tx.Rollback(cleanup); err != nil {
							t.Error(err)
						}
					}()
					if _, err := tx.Exec(ctx, `SET LOCAL statement_timeout='2s'; SET LOCAL lock_timeout='1s'`); err != nil {
						t.Fatal(err)
					}
					query := statement
					if sample == 0 {
						query = "EXPLAIN (ANALYZE,BUFFERS,WAL,FORMAT JSON) " + statement
					}
					started := time.Now()
					rows := proxyRetirementNativeRows(t, ctx, tx, query, args)
					if sample == 0 {
						var raw []byte
						if !rows.Next() {
							rows.Close()
							t.Fatal("missing query plan")
						}
						if err := rows.Scan(&raw); err != nil {
							rows.Close()
							t.Fatal(err)
						}
						rows.Close()
						var plans []struct{ Plan providerAuthorityQueryPlan }
						if err := json.Unmarshal(raw, &plans); err != nil || len(plans) != 1 {
							t.Fatal("invalid plan", err)
						}
						p := plans[0].Plan
						if p.Kind != "LockRows" || len(p.Plans) != 1 || p.Rows != float64(selection.want) || !p.Plans[0].bounded(selection.want) {
							t.Fatalf("lock query lost point bound: %s", raw)
						}
						t.Logf("instrumented default planner=%s", raw)
						return
					}
					count := 0
					for rows.Next() {
						var enabled bool
						if err := rows.Scan(&enabled); err != nil || !enabled {
							rows.Close()
							t.Fatal("invalid authority projection", err)
						}
						count++
					}
					rows.Close()
					if err := rows.Err(); err != nil || count != selection.want {
						t.Fatal("authority row count differs", count, err)
					}
					if sample > 1 {
						samples = append(samples, time.Since(started))
					}
				}()
			}
			slices.Sort(samples)
			t.Logf("returned=%d; 12 warm statement/transfer/typed-scan samples median=%s range=%s..%s; BEGIN/setup/ROLLBACK/pool acquisition excluded; no full-operation latency claim", selection.want, samples[6], samples[0], samples[11])
		})
	}
}
