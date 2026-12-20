//go:build integration

package postgres

import (
	"context"
	"fmt"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
)

type hibpConfigurationQuerySample struct {
	sql      string
	args     []any
	duration time.Duration
}
type hibpConfigurationTrace struct {
	mu      sync.Mutex
	samples []hibpConfigurationQuerySample
}
type hibpConfigurationQueryKey struct{}

func (c *hibpConfigurationTrace) TraceQueryStart(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	if !strings.Contains(data.SQL, "hibp_cache_profiles") && !strings.Contains(data.SQL, "hibp_cache_resets") {
		return ctx
	}
	return context.WithValue(ctx, hibpConfigurationQueryKey{}, struct {
		sample hibpConfigurationQuerySample
		start  time.Time
	}{hibpConfigurationQuerySample{sql: data.SQL, args: append([]any(nil), data.Args...)}, time.Now()})
}
func (c *hibpConfigurationTrace) TraceQueryEnd(ctx context.Context, _ *pgx.Conn, _ pgx.TraceQueryEndData) {
	v, ok := ctx.Value(hibpConfigurationQueryKey{}).(struct {
		sample hibpConfigurationQuerySample
		start  time.Time
	})
	if !ok {
		return
	}
	v.sample.duration = time.Since(v.start)
	c.mu.Lock()
	c.samples = append(c.samples, v.sample)
	c.mu.Unlock()
}

func hibpConfigurationTracePool(t *testing.T, ctx context.Context, original *database.Pool) (*database.Pool, *hibpConfigurationTrace) {
	t.Helper()
	trace := &hibpConfigurationTrace{}
	pool, err := database.Connect(ctx, database.Config{DSN: os.Getenv("IDENTITY_RISK_POSTGRES_TEST_DSN"), MaxConns: 2, Configure: func(c *database.PoolConfig) error {
		c.ConnConfig.Database = original.Raw().Config().ConnConfig.Database
		c.ConnConfig.Tracer = trace
		return nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cleanup, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if err := pool.Close(cleanup); err != nil {
			t.Error(err)
		}
	})
	return pool, trace
}

func hibpConfigurationQueryVolume(t *testing.T, ctx context.Context, pool *database.Pool, c HIBPConfigurationChangeConfig) {
	t.Helper()
	// An intentionally dominant synthetic tenant has 10,001 opaque profiles.
	// No provider data, commands or fake lifecycle effects are inserted.
	_, err := pool.Raw().Exec(ctx, `INSERT INTO risk_store.hibp_cache_profiles(tenant_id,profile_id,configuration_version,policy_id,policy_version,authority_namespace,revision)
SELECT $1,decode(lpad(to_hex(i),32,'0'),'hex'),$2,$3,$4::text::numeric,$5,1 FROM generate_series(1,10000) AS i`, string(c.Profile.TenantID), c.Current.Version(), c.Profile.PolicyID, fmt.Sprint(c.Profile.PolicyVersion), c.Profile.AuthorityNamespace)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Raw().Exec(ctx, `ANALYZE risk_store.hibp_cache_profiles; ANALYZE risk_store.hibp_cache_resets`); err != nil {
		t.Fatal(err)
	}
}

func hibpConfigurationQueryEvidence(t *testing.T, ctx context.Context, pool *database.Pool, a *HIBPConfigurationChangeAuthority, trace *hibpConfigurationTrace) {
	t.Helper()
	// These are the executed driver SQL/argument types, not interpolated SQL.
	// Actual synthetic values stay out of automatic diagnostic output.
	trace.mu.Lock()
	samples := append([]hibpConfigurationQuerySample(nil), trace.samples...)
	trace.mu.Unlock()
	seen := map[string]bool{}
	for _, sample := range samples {
		if seen[sample.sql] || strings.HasPrefix(sample.sql, "SET LOCAL") {
			continue
		}
		seen[sample.sql] = true
		types := make([]string, len(sample.args))
		for i, arg := range sample.args {
			types[i] = fmt.Sprintf("%T", arg)
		}
		t.Logf("executed native SQL=%s binding-types=%v observed-client-duration=%s", sample.sql, types, sample.duration)
	}
	var server string
	if err := pool.Raw().QueryRow(ctx, `SHOW server_version`).Scan(&server); err != nil {
		t.Fatal(err)
	}
	t.Logf("isolated PG=%s profiles=10001 dominant-tenant=100%% effect-history=2; not a production-scale latency claim", server)
	for _, missing := range []bool{false, true} {
		args := a.profileArgs()
		if missing {
			args[1] = make([]byte, 16)
		}
		for i := 0; i < 3; i++ {
			rows, err := pool.Raw().Query(ctx, `EXPLAIN (ANALYZE,BUFFERS,COSTS OFF) `+a.currentSQL(false), args...)
			if err != nil {
				t.Fatal(err)
			}
			for rows.Next() {
				var line string
				if err := rows.Scan(&line); err != nil {
					rows.Close()
					t.Fatal(err)
				}
				// The binding predicate is deployment metadata; retain access work,
				// actual row counts and timing, not its literal settings/scope.
				if !strings.Contains(line, "Filter:") && !strings.Contains(line, "Cond:") {
					t.Logf("profile no-match=%v repetition=%d %s", missing, i, line)
				}
			}
			if err := rows.Err(); err != nil {
				rows.Close()
				t.Fatal(err)
			}
			rows.Close()
		}
	}
}
