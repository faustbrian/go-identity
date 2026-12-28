//go:build integration

package postgres

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	kernel "github.com/faustbrian/go-identity/postgres"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
	migrations "github.com/faustbrian/go-migrations/v3"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
)

type providerDeletionIssuanceBatchTrace struct {
	queries int
	args    []any
}

func (p *providerDeletionIssuanceBatchTrace) TraceQueryStart(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	p.queries++
	p.args = append([]any(nil), data.Args...)
	return ctx
}

func (*providerDeletionIssuanceBatchTrace) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {
}

func TestSSOProviderDeletionIssuanceBatch(t *testing.T) {
	ctx, pool, _ := anonymousSessionDatabase(t)
	installProviderDeletionIssuanceBatchHistory(t, ctx, pool)
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version)
VALUES('guest-tenant','issuer-original-user','active',1)`); err != nil {
		t.Fatal("create native receipt owner", err)
	}
	purposes := []string{"identity.sso.oidc-callback", "identity.sso.oauth-callback", "identity.sso.saml-acs", "identity.sso.saml-idp-init"}
	ids := make([]identity.CommandID, 64)
	want := make([]SSOProviderDeletionIssuanceReceipt, len(ids))
	for i := range ids {
		id, raw := providerDeletionIssuanceBatchID(i)
		ids[i] = id
		purpose := purposes[i%len(purposes)]
		if _, err := pool.Raw().Exec(ctx, `INSERT INTO session_store.session_issuances
 (tenant_id,command_id,purpose,user_id,session_id,family_id,binding_digest,record_digest)
 VALUES('guest-tenant',$1,$2,'issuer-original-user',$3,$4,$5,$6)`, raw, purpose,
			fmt.Sprintf("batch-session-%d", i), fmt.Sprintf("batch-family-%d", i), sha256SumBytes("binding"), sha256SumBytes("record")); err != nil {
			t.Fatal("insert native positive issuer receipt", err)
		}
		want[i] = SSOProviderDeletionIssuanceReceipt{CommandID: id, Purpose: purpose, UserID: "issuer-original-user"}
	}
	nonEnterprise, raw := providerDeletionIssuanceBatchID(64)
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO session_store.session_issuances
 (tenant_id,command_id,purpose,user_id,session_id,family_id,binding_digest,record_digest)
 VALUES('guest-tenant',$1,'identity.session.issue','issuer-original-user','ordinary-session','ordinary-family',$2,$3)`, raw, sha256SumBytes("binding"), sha256SumBytes("record")); err != nil {
		t.Fatal("insert unrelated receipt purpose", err)
	}
	trace := &providerDeletionIssuanceBatchTrace{}
	observedPool, err := database.Connect(ctx, database.Config{
		DSN: os.Getenv("IDENTITY_POSTGRES_TEST_DSN"), MaxConns: 1,
		Configure: func(c *database.PoolConfig) error {
			c.ConnConfig.Database = pool.Raw().Config().ConnConfig.Database
			c.ConnConfig.Tracer = trace
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := kernel.ResolveIssuancePrivacy(ctx, observedPool); err != nil {
		t.Fatal("resolve issuance privacy", err)
	}
	t.Cleanup(func() {
		cleanup, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if err := observedPool.Close(cleanup); err != nil {
			t.Error("close observed native pool", err)
		}
	})
	repo, err := NewRepository(observedPool, Config{Schema: "session_store", MaximumDuration: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	t.Run("all profiles and maximum batch use one native typed query", func(t *testing.T) {
		trace.queries = 0
		got, err := repo.ObserveSSOProviderDeletionIssuances(ctx, "guest-tenant", ids)
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Fatal("wrong positive issuer receipts", got, err)
		}
		if trace.queries != 1 || len(trace.args) != 2 {
			t.Fatal("batch did not use exactly one query and one ID-array parameter", trace.queries, len(trace.args))
		}
		bound, ok := trace.args[1].([][]byte)
		if !ok || len(bound) != 64 {
			t.Fatalf("expected native bytea[] binding, got %T", trace.args[1])
		}
	})
	t.Run("positive subset follows input rather than insertion order", func(t *testing.T) {
		missing, _ := providerDeletionIssuanceBatchID(65)
		got, err := repo.ObserveSSOProviderDeletionIssuances(ctx, "guest-tenant", []identity.CommandID{ids[63], missing, ids[1], nonEnterprise, ids[0]})
		expected := []SSOProviderDeletionIssuanceReceipt{want[63], want[1], want[0]}
		if err != nil || !reflect.DeepEqual(got, expected) {
			t.Fatal("wrong ordered positive-only subset", got, err)
		}
	})
	t.Run("tenant is exact", func(t *testing.T) {
		got, err := repo.ObserveSSOProviderDeletionIssuances(ctx, "other-tenant", ids)
		if err != nil || len(got) != 0 {
			t.Fatal("cross-tenant receipt disclosure", got, err)
		}
	})
	t.Run("empty performs no SQL even when caller is canceled", func(t *testing.T) {
		canceled, cancel := context.WithCancel(ctx)
		cancel()
		trace.queries = 0
		got, err := repo.ObserveSSOProviderDeletionIssuances(canceled, "guest-tenant", nil)
		if err != nil || len(got) != 0 || trace.queries != 0 {
			t.Fatal("empty observation performed IO", got, err, trace.queries)
		}
	})
	t.Run("reject invalid input before SQL", func(t *testing.T) {
		oversized := append(append([]identity.CommandID(nil), ids...), nonEnterprise)
		for _, test := range []struct {
			name   string
			tenant identity.TenantID
			ids    []identity.CommandID
		}{
			{"invalid tenant", "", ids[:1]},
			{"invalid ID", "guest-tenant", []identity.CommandID{ids[0], "not-canonical"}},
			{"zero ID", "guest-tenant", []identity.CommandID{"AAAAAAAAAAAAAAAAAAAAAA"}},
			{"noncanonical trailing bits", "guest-tenant", []identity.CommandID{"AAAAAAAAAAAAAAAAAAAAAB"}},
			{"duplicate ID", "guest-tenant", []identity.CommandID{ids[0], ids[0]}},
			{"oversized", "guest-tenant", oversized},
		} {
			t.Run(test.name, func(t *testing.T) {
				trace.queries = 0
				got, err := repo.ObserveSSOProviderDeletionIssuances(ctx, test.tenant, test.ids)
				if !errors.Is(err, session.ErrInvalidSessionCommand) || len(got) != 0 || trace.queries != 0 {
					t.Fatal("invalid input reached storage", got, err, trace.queries)
				}
			})
		}
	})
}

func providerDeletionIssuanceBatchID(ordinal int) (identity.CommandID, []byte) {
	digest := sha256.Sum256([]byte(fmt.Sprintf("provider-deletion-batch-%d", ordinal)))
	raw := append([]byte(nil), digest[:16]...)
	return identity.CommandID(base64.RawURLEncoding.EncodeToString(raw)), raw
}

func sha256SumBytes(value string) []byte {
	digest := sha256.Sum256([]byte(value))
	return digest[:]
}

func installProviderDeletionIssuanceBatchHistory(t *testing.T, ctx context.Context, pool *database.Pool) {
	t.Helper()
	for _, source := range []migrations.Source{
		SSOOIDCSigninMigrationSource{Schema: "session_store", Version: 80, ValidationVersion: 81, PreviousConstraint: "session_issuances_purpose_anonymous_v1"},
		SSOOAuth2SigninMigrationSource{Schema: "session_store", Version: 82, ValidationVersion: 83},
		SSOSAMLSigninMigrationSource{Schema: "session_store", Version: 84, ValidationVersion: 85},
		SSOSAMLIDPSigninMigrationSource{Schema: "session_store", Version: 86, ValidationVersion: 87},
	} {
		history, err := source.Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, step := range history {
			if _, err := pool.Raw().Exec(ctx, step.UpSQL()); err != nil {
				t.Fatal("apply native issuer history", err)
			}
		}
	}
}

func TestSSOProviderDeletionIssuanceBatchQueryAtScale(t *testing.T) {
	ctx, pool, _ := anonymousSessionDatabase(t)
	installProviderDeletionIssuanceBatchHistory(t, ctx, pool)
	// Native types/checks/indexes are retained; FK authority and issuer writes
	// are outside this read-only query measurement.
	if _, err := pool.Raw().Exec(ctx, `CREATE SCHEMA provider_deletion_batch_plan;
CREATE TABLE provider_deletion_batch_plan.session_issuances
 (LIKE session_store.session_issuances INCLUDING ALL);
INSERT INTO provider_deletion_batch_plan.session_issuances
 (tenant_id,command_id,purpose,user_id,session_id,family_id,binding_digest,record_digest)
SELECT CASE WHEN g<=49800 THEN 'batch-dense' WHEN g<=49900 THEN 'batch-sparse' ELSE 'batch-other' END,
 substring(sha256(convert_to('provider-deletion-batch-'||g,'UTF8')) FROM 1 FOR 16),
 CASE g%4 WHEN 0 THEN 'identity.sso.oidc-callback' WHEN 1 THEN 'identity.sso.oauth-callback'
 WHEN 2 THEN 'identity.sso.saml-acs' ELSE 'identity.sso.saml-idp-init' END,
 'user-'||lpad((g%100)::text,3,'0'),'session-'||g,'family-'||g,
 sha256(convert_to('binding-'||g,'UTF8')),sha256(convert_to('record-'||g,'UTF8'))
FROM generate_series(1,50000) g;
ANALYZE provider_deletion_batch_plan.session_issuances`); err != nil {
		t.Fatal("populate representative native issuer corpus", err)
	}
	var engine, columns, indexes string
	if err := pool.Raw().QueryRow(ctx, `SELECT version(),
 (SELECT string_agg(a.attname||' '||format_type(a.atttypid,a.atttypmod)||
 CASE WHEN a.attcollation=0 THEN '' ELSE ' COLLATE '||a.attcollation::regcollation::text END,E'\n' ORDER BY a.attnum)
 FROM pg_attribute a WHERE a.attrelid='provider_deletion_batch_plan.session_issuances'::regclass AND a.attnum>0 AND NOT a.attisdropped),
 (SELECT string_agg(pg_get_indexdef(i.indexrelid)||' valid='||i.indisvalid::text,E'\n' ORDER BY i.indexrelid)
 FROM pg_index i WHERE i.indrelid='provider_deletion_batch_plan.session_issuances'::regclass)`).Scan(&engine, &columns, &indexes); err != nil {
		t.Fatal("inspect native query environment", err)
	}
	var dense, sparse, other, purposes int
	var averageRowBytes float64
	if err := pool.Raw().QueryRow(ctx, `SELECT count(*) FILTER (WHERE tenant_id='batch-dense'),
 count(*) FILTER (WHERE tenant_id='batch-sparse'),count(*) FILTER (WHERE tenant_id='batch-other'),
 count(DISTINCT purpose),avg(pg_column_size(s)) FROM provider_deletion_batch_plan.session_issuances s`).Scan(&dense, &sparse, &other, &purposes, &averageRowBytes); err != nil || dense != 49800 || sparse != 100 || other != 100 || purposes != 4 {
		t.Fatal("wrong scale corpus distribution", dense, sparse, other, purposes, err)
	}
	t.Logf("engine=%s; native_pgxtype_mode=%s; synthetic_rows=%d dense/%d sparse/%d other; purpose_profiles=%d; user_cardinality=100; average_row_bytes=%.1f; columns:\n%s\nindexes:\n%s", engine, pool.Raw().Config().ConnConfig.DefaultQueryExecMode, dense, sparse, other, purposes, averageRowBytes, columns, indexes)
	t.Log("New query has no predecessor: incremental cost is one native SELECT per batch, at most 64 unique-key probes; owning public observation is measured separately below. One discarded warmup, three warm measurements with native string and [][]byte bindings, normal planner, no concurrent load/cold-cache/churn/production claim. Client observation latency includes pool acquisition/decoding; explain is separately instrumented. No SSO/account/session authorization or cascade/revocation latency claim.")
	repo, err := NewRepository(pool, Config{Schema: "provider_deletion_batch_plan", MaximumDuration: 3 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name, tenant string
		first, count int
		step         int
		found        int
	}{
		{"dense/one", "batch-dense", 1, 1, 1, 1},
		{"dense/maximum", "batch-dense", 1, 64, 1, 64},
		{"sparse/one", "batch-sparse", 49801, 1, 1, 1},
		{"sparse/maximum", "batch-sparse", 49801, 64, 1, 64},
		{"other/maximum", "batch-other", 49901, 64, 1, 64},
		{"dense/missing", "batch-dense", 50001, 64, 1, 0},
		{"sparse/wrong-tenant", "batch-sparse", 1, 64, 1, 0},
		{"dense/mixed", "batch-dense", 49769, 64, 1, 32},
		{"absent/maximum", "batch-absent", 1, 64, 1, 0},
		{"dense/reverse", "batch-dense", 64, 64, -1, 64},
	} {
		t.Run(test.name, func(t *testing.T) {
			ids, rawIDs := make([]identity.CommandID, test.count), make([][]byte, test.count)
			for i := range ids {
				ids[i], rawIDs[i] = providerDeletionIssuanceBatchID(test.first + test.step*i)
			}
			query := providerDeletionIssuanceBatchSelect(repo.schema)
			t.Logf("SQL=%s; native_go_types=[string [][]uint8]; input_count=%d tenant=%s", query, len(ids), test.tenant)
			for sample := 0; sample < 4; sample++ {
				started := time.Now()
				got, err := repo.ObserveSSOProviderDeletionIssuances(ctx, identity.TenantID(test.tenant), ids)
				client := time.Since(started)
				if err != nil || len(got) != test.found {
					t.Fatal("wrong exact scale receipt count", len(got), test.found, err)
				}
				for i, receipt := range got {
					ordinal := test.first + test.step*i
					purpose := []string{"identity.sso.oidc-callback", "identity.sso.oauth-callback", "identity.sso.saml-acs", "identity.sso.saml-idp-init"}[ordinal%4]
					if receipt.CommandID != ids[i] || receipt.Purpose != purpose || receipt.UserID != identity.UserID(fmt.Sprintf("user-%03d", ordinal%100)) {
						t.Fatal("wrong exact ordered scale receipt", receipt)
					}
				}
				var encoded []byte
				if err := pool.Raw().QueryRow(ctx, "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) "+query, test.tenant, rawIDs).Scan(&encoded); err != nil {
					t.Fatal("explain exact batch SQL/bindings", err)
				}
				var plans []struct {
					Plan          adminRevokePairQueryPlan
					PlanningTime  float64 `json:"Planning Time"`
					ExecutionTime float64 `json:"Execution Time"`
				}
				if err := json.Unmarshal(encoded, &plans); err != nil || len(plans) != 1 {
					t.Fatal("decode exact batch plan", err)
				}
				root := plans[0].Plan
				if root.ActualRows != float64(test.found) || root.SharedHitBlocks+root.SharedReadBlocks > float64(32*test.count) {
					t.Fatalf("wrong result or unbounded batch buffer work: %s", encoded)
				}
				var indexed bool
				var inspect func(adminRevokePairQueryPlan)
				inspect = func(node adminRevokePairQueryPlan) {
					if node.Relation == "session_issuances" && strings.Contains(node.NodeType, "Scan") {
						examined := node.ActualRows + node.RemovedFilter + node.RemovedRecheck
						commandProbe := node.Index != "" && strings.Contains(node.IndexCondition, "command_id")
						emptyTenantProbe := test.tenant == "batch-absent" && node.Index != "" &&
							strings.Contains(node.IndexCondition, "tenant_id") && examined == 0
						indexed = indexed || commandProbe || emptyTenantProbe
						if (!commandProbe && !emptyTenantProbe) || node.ActualLoops > float64(test.count) || examined > 1 {
							t.Errorf("batch receipt access is not bounded exact indexed probes: %+v", node)
						}
					}
					for _, child := range node.Plans {
						inspect(child)
					}
				}
				inspect(root)
				if !indexed {
					t.Error("missing native command-key index probe")
				}
				if sample > 0 {
					t.Logf("warm_sample=%d returned=%d client_observation=%s planning_ms=%g execution_ms=%g exact_json_plan=%s", sample, len(got), client, plans[0].PlanningTime, plans[0].ExecutionTime, encoded)
				}
			}
		})
	}
}
