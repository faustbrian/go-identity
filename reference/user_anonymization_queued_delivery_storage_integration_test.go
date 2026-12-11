//go:build integration

package reference

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

func ProveQueuedDeliveryStorageReadiness(t *testing.T, ctx context.Context, pool *pgxpool.Pool) {
	t.Helper()
	proveDeliveryStorageReadiness(t, ctx, pool, userAnonymizationQueuedDeliveryStorageSQL)
}

func ProveExpiredDeliveryStorageReadiness(t *testing.T, ctx context.Context, pool *pgxpool.Pool) {
	t.Helper()
	proveDeliveryStorageReadiness(t, ctx, pool, userAnonymizationExpiredDeliveryStorageSQL)
}

func ProveMagicLinkDeliveryStorageReadiness(t *testing.T, ctx context.Context, pool *pgxpool.Pool) {
	t.Helper()
	proveDeliveryStorageReadiness(t, ctx, pool, userAnonymizationMagicLinkDeliveryStorageSQL)
}

func proveDeliveryStorageReadiness(t *testing.T, ctx context.Context, pool *pgxpool.Pool, query string) {
	t.Helper()
	var samples []time.Duration
	for i := range 4 {
		start := time.Now()
		var ready bool
		if err := pool.QueryRow(ctx, query).Scan(&ready); err != nil || !ready {
			t.Fatal("configured projection and index are not ready", err)
		}
		if i != 0 {
			samples = append(samples, time.Since(start))
		}
	}
	var plan []byte
	if err := pool.QueryRow(ctx, "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) "+query).Scan(&plan); err != nil {
		t.Fatal("measure the exact catalog readiness query", err)
	}
	var root []struct {
		Plan struct {
			Rows float64 `json:"Actual Rows"`
			Hits int     `json:"Shared Hit Blocks"`
			Read int     `json:"Shared Read Blocks"`
		}
	}
	if err := json.Unmarshal(plan, &root); err != nil || len(root) != 1 || root[0].Plan.Rows != 1 || root[0].Plan.Hits+root[0].Plan.Read > 32 {
		t.Fatal("readiness is not a bounded catalog check", err)
	}
	t.Logf("delivery readiness has no bind parameters; installed Reference schema, warm client timings=%v; PostgreSQL plan=%s", samples, plan)
}
