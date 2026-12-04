//go:build integration && queryperformance

package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	kernel "github.com/faustbrian/go-identity/postgres"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
)

// Reuses the existing installed-schema fixture, EXPLAIN node codec and warm
// sequential sampling precedent. This is not a production or contention test.
func TestProviderInfoMetadataQueriesStayPointBounded(t *testing.T) {
	ctx, db, dense := providerInfoMetadataFixture(t, 30000)
	if _, err := db.Exec(ctx, `SET statement_timeout='2s'; SET lock_timeout='1s';
 ANALYZE identity.users; ANALYZE identity.accounts; ANALYZE identity.account_credentials;
 ANALYZE identity.credential_references; ANALYZE oauth_rp.token_sets`); err != nil {
		t.Fatal(err)
	}
	var engine string
	var total, denseRows, tenants, smallest, largest int
	if err := db.QueryRow(ctx, `SELECT version()`).Scan(&engine); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRow(ctx, `SELECT count(*),count(*) FILTER(WHERE tenant_id='tenant'),count(DISTINCT tenant_id) FROM oauth_rp.token_sets`).Scan(&total, &denseRows, &tenants); err != nil || total != 30000 || denseRows != 24000 || tenants != 61 {
		t.Fatal("representative token distribution differs", total, denseRows, tenants, err)
	}
	if err := db.QueryRow(ctx, `SELECT min(n),max(n) FROM (SELECT count(*) n FROM oauth_rp.token_sets WHERE tenant_id<>'tenant' GROUP BY tenant_id) sparse`).Scan(&smallest, &largest); err != nil || smallest != 100 || largest != 100 {
		t.Fatal("sparse tenant distribution differs", smallest, largest, err)
	}
	t.Logf("engine=%s; synthetic token/account/user/credential/association rows each=%d; dense tenant=%d; sparse tenants=60 rows each=100; isolated default-planner, warm sequential samples, no competing load; not production scale/cold-cache/contention evidence", engine, total, denseRows)
	for _, statement := range []string{
		`SELECT table_schema||'.'||table_name||'.'||column_name||'='||udt_schema||'.'||udt_name FROM information_schema.columns WHERE (table_schema='oauth_rp' AND table_name='token_sets') OR (table_schema='identity' AND table_name IN ('users','accounts','credential_references','account_credentials')) ORDER BY table_schema,table_name,ordinal_position`,
		`SELECT indexdef FROM pg_indexes WHERE (schemaname='oauth_rp' AND tablename='token_sets') OR (schemaname='identity' AND tablename IN ('users','accounts','credential_references','account_credentials')) ORDER BY schemaname,tablename,indexname`,
		`SELECT c.oid::regclass::text||' heap_bytes='||pg_relation_size(c.oid)::text||' index_bytes='||pg_indexes_size(c.oid)::text FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE (n.nspname='oauth_rp' AND c.relname='token_sets') OR (n.nspname='identity' AND c.relname IN ('users','accounts','credential_references','account_credentials')) ORDER BY c.oid::regclass::text`,
	} {
		rows, err := db.Query(ctx, statement)
		if err != nil {
			t.Fatal(err)
		}
		for rows.Next() {
			var metadata string
			if err := rows.Scan(&metadata); err != nil {
				rows.Close()
				t.Fatal(err)
			}
			t.Log(metadata)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
	}
	sparse := providerInfoMetadataSelection(24001)
	for _, selection := range []struct {
		name   string
		p      kernel.ProviderAccountAdmission
		change func(*kernel.ProviderAccountAdmission)
		want   int
	}{
		{"dense-hit", dense, nil, 1},
		{"sparse-hit", sparse, nil, 1},
		{"dense-miss", dense, func(p *kernel.ProviderAccountAdmission) { p.Account.ID = "missing" }, 0},
		{"sparse-miss", sparse, func(p *kernel.ProviderAccountAdmission) { p.Account.ID = "missing" }, 0},
		{"foreign-tenant", dense, func(p *kernel.ProviderAccountAdmission) { p.Account.TenantID = "missing" }, 0},
		{"stale-version", dense, func(p *kernel.ProviderAccountAdmission) { p.SocialLinkVersion++ }, 0},
	} {
		t.Run(selection.name, func(t *testing.T) {
			p := selection.p
			if selection.change != nil {
				selection.change(&p)
			}
			statement, args := providerInfoMetadataSQL("oauth_rp"), providerInfoMetadataArgs(p)
			bindings := make([]string, len(args))
			for i, arg := range args {
				bindings[i] = fmt.Sprintf("$%d=%T", i+1, arg)
			}
			t.Logf("native SQL=%s; bindings=%s; numeric-version parameters are canonical decimal strings with explicit numeric casts", statement, strings.Join(bindings, ", "))
			var raw []byte
			if err := db.QueryRow(ctx, "EXPLAIN (ANALYZE,BUFFERS,FORMAT JSON) "+statement, args...).Scan(&raw); err != nil {
				t.Fatal("explain exact metadata query", err)
			}
			var plans []struct{ Plan providerAuthorityQueryPlan }
			if err := json.Unmarshal(raw, &plans); err != nil || len(plans) != 1 || plans[0].Plan.Rows != float64(selection.want) || !providerInfoPointPlan(plans[0].Plan) {
				t.Fatalf("metadata query exceeded existing point-index work: %v\n%s", err, raw)
			}
			t.Logf("default-planner instrumented execution=%s", raw)
			var samples []time.Duration
			for sample := range 14 {
				var version string
				var at time.Time
				start := time.Now()
				err := db.QueryRow(ctx, statement, args...).Scan(&version, &at)
				elapsed := time.Since(start)
				if selection.want == 0 {
					if !errors.Is(err, pgx.ErrNoRows) {
						t.Fatal("no-match returned data or an operational error", err)
					}
				} else if err != nil || version != "2" || at.IsZero() {
					t.Fatal("exact native version/time projection differs", err)
				}
				if sample >= 2 {
					samples = append(samples, elapsed)
				}
			}
			slices.Sort(samples)
			t.Logf("returned_rows=%d warm_samples=12 statement/transfer/typed-scan median=%s range=%s..%s; one acquired connection, no pool acquisition/session/policy overhead", selection.want, samples[6], samples[0], samples[11])
		})
	}

	pool, err := database.Connect(ctx, database.Config{DSN: db.Config().ConnString(), MaxConns: 1, Configure: func(c *database.PoolConfig) error {
		c.ConnConfig.Database = db.Config().Database
		return nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		cleanup, stop := context.WithTimeout(context.Background(), 3*time.Second)
		defer stop()
		if err := pool.Close(cleanup); err != nil {
			t.Error(err)
		}
	}()
	directory, err := kernel.NewRepository(pool, kernel.Config{MaximumDuration: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	var samples []time.Duration
	for sample := range 14 {
		start := time.Now()
		p, err := directory.GetOwnedProviderAccount(ctx, dense.Account.TenantID, dense.Account.UserID, dense.Account.ID)
		if err != nil || p != dense {
			t.Fatal("kernel owning-account read differs", err)
		}
		var version string
		var at time.Time
		if err := pool.Raw().QueryRow(ctx, providerInfoMetadataSQL("oauth_rp"), providerInfoMetadataArgs(p)...).Scan(&version, &at); err != nil || version != "2" || at.IsZero() {
			t.Fatal("two-read provider-info storage slice differs", err)
		}
		if sample >= 2 {
			samples = append(samples, time.Since(start))
		}
	}
	slices.Sort(samples)
	t.Logf("provider-info owning storage slice: exactly two primary reads per success, kernel GetOwnedProviderAccount then new metadata query; 12 warm samples including pool acquisition, round trips/typed scan; median=%s range=%s..%s; session admission and two current-policy decisions remain separately owned and are not represented as full-operation timing", samples[6], samples[0], samples[11])
}

func providerInfoPointPlan(p providerAuthorityQueryPlan) bool {
	if p.Loops > 1 || p.Rows+p.Filtered > 1 {
		return false
	}
	if p.Relation != "" {
		if p.Kind != "Index Scan" && p.Kind != "Index Only Scan" {
			return false
		}
		keys := []string{"tenant_id"}
		switch p.Relation {
		case "token_sets", "accounts":
			keys = append(keys, "account_id")
		case "users":
			keys = append(keys, "user_id")
		case "account_credentials", "credential_references":
			keys = append(keys, "user_id", "credential_id")
		default:
			return false
		}
		if p.Index == "" {
			return false
		}
		for _, key := range keys {
			if !strings.Contains(p.Condition, key) {
				return false
			}
		}
	}
	for _, child := range p.Plans {
		if !providerInfoPointPlan(child) {
			return false
		}
	}
	return true
}
