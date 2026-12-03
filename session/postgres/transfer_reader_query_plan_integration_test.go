//go:build integration

package postgres

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

func TestTransferReaderPairQueryPlanAtScale(t *testing.T) {
	ctx, pool, _ := anonymousSessionDatabase(t)
	conn, err := pool.Raw().Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Release()
	history, err := (TransferMigrationSource{Schema: "session_store", Version: 120}).Load(ctx)
	if err != nil || len(history) != 1 {
		t.Fatal("load native transfer link storage", err)
	}
	install, err := conn.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = install.Rollback(ctx) }()
	if _, err := install.Exec(ctx, history[0].UpSQL()); err != nil {
		t.Fatal("install empty native transfer link table", err)
	}
	if err := install.Commit(ctx); err != nil {
		t.Fatal(err)
	}

	// LIKE retains native domains, collations, checks and all digest, child,
	// source and family indexes. It omits foreign keys: synthetic identities
	// and native-width JSON measure this exact read, not FK or authentication work.
	if _, err := conn.Exec(ctx, `CREATE SCHEMA transfer_reader_plan;
CREATE TABLE transfer_reader_plan.sessions (LIKE session_store.sessions INCLUDING ALL);
CREATE TABLE transfer_reader_plan.families (LIKE session_store.families INCLUDING ALL);
CREATE TABLE transfer_reader_plan.session_transfer_links (LIKE session_store.session_transfer_links INCLUDING ALL)`); err != nil {
		t.Fatal("clone native transfer read storage", err)
	}
	_, record := anonymousSessionMappingFixture(t)
	payload, expires, err := encodeRecord(record)
	if err != nil {
		t.Fatal("encode native-width session template", err)
	}
	recordSpec, err := record.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Exec(ctx, `WITH corpus AS (
 SELECT CASE WHEN g<=49900 THEN 'plan-dense' ELSE 'plan-sparse' END AS tenant_id,
        CASE WHEN g<=49900 THEN g ELSE g-49900 END AS ordinal
 FROM generate_series(1,50000) g
), identities AS (
 SELECT tenant_id,ordinal,'ordinary-'||lpad(ordinal::text,6,'0') AS session_id,
        'user-'||lpad((ordinal%100)::text,3,'0') AS user_id,
        'family-'||lpad(ordinal::text,6,'0') AS family_id
 FROM corpus
), sessions AS (
 SELECT tenant_id,session_id,user_id,family_id FROM identities
 UNION ALL
 SELECT tenant_id,'child-'||lpad(ordinal::text,6,'0'),user_id,family_id
 FROM identities WHERE (tenant_id='plan-dense' AND ordinal<=500)
                    OR (tenant_id='plan-sparse' AND ordinal<=5)
 UNION ALL
 SELECT tenant_id,'child-fanout-'||lpad(sibling::text,6,'0'),user_id,family_id
 FROM identities CROSS JOIN generate_series(1,1024) sibling
 WHERE tenant_id='plan-dense' AND ordinal=500
)
INSERT INTO transfer_reader_plan.sessions
 (tenant_id,session_id,user_id,family_id,version,family_version,state,digest_version,digest,expires_at,record)
SELECT tenant_id,session_id,user_id,family_id,1,1,'active',1,
       sha256(convert_to(tenant_id||':'||session_id,'UTF8')),$2,
       $1::jsonb||jsonb_build_object('TenantID',tenant_id,'SessionID',session_id,
         'UserID',user_id,'FamilyID',family_id,'Version',1,'FamilyVersion',1)
FROM sessions`, pgx.QueryExecModeExec, string(payload), expires); err != nil {
		t.Fatal("populate 50,000 ordinary sessions and the transfer child distributions", err)
	}
	if _, err := conn.Exec(ctx, `INSERT INTO transfer_reader_plan.families
 (tenant_id,family_id,user_id,version,state,issued_at)
SELECT DISTINCT tenant_id,family_id,user_id,1,'active',$1
FROM transfer_reader_plan.sessions`, pgx.QueryExecModeExec, recordSpec.IssuedAt.UTC().Format(storedTimeLayout)); err != nil {
		t.Fatal("populate source families", err)
	}
	if _, err := conn.Exec(ctx, `INSERT INTO transfer_reader_plan.session_transfer_links
 (tenant_id,child_session_id,source_session_id,source_version,source_family_version,target_origin,target_audience,delivery)
SELECT tenant_id,session_id,CASE WHEN session_id LIKE 'child-fanout-%' THEN 'ordinary-000500'
       ELSE replace(session_id,'child-','ordinary-') END,1,1,
       'https://transfer.example.test','service-a','response'
FROM transfer_reader_plan.sessions WHERE session_id LIKE 'child-%';
ANALYZE transfer_reader_plan.sessions;
ANALYZE transfer_reader_plan.families;
ANALYZE transfer_reader_plan.session_transfer_links`); err != nil {
		t.Fatal("populate native-width families and transfer fraction with fresh statistics", err)
	}
	var ordinary, dense, sparse, families, denseLinks, sparseLinks int
	var averageRowBytes float64
	if err := conn.QueryRow(ctx, `SELECT
 count(*) FILTER (WHERE session_id LIKE 'ordinary-%'),
 count(*) FILTER (WHERE tenant_id='plan-dense'),count(*) FILTER (WHERE tenant_id='plan-sparse'),
 avg(pg_column_size(s)),
 (SELECT count(*) FROM transfer_reader_plan.families),
 (SELECT count(*) FROM transfer_reader_plan.session_transfer_links WHERE tenant_id='plan-dense'),
 (SELECT count(*) FROM transfer_reader_plan.session_transfer_links WHERE tenant_id='plan-sparse')
 FROM transfer_reader_plan.sessions s`).Scan(&ordinary, &dense, &sparse, &averageRowBytes, &families, &denseLinks, &sparseLinks); err != nil || ordinary != 50000 || dense != 51424 || sparse != 105 || families != 50000 || denseLinks != 1524 || sparseLinks != 5 {
		t.Fatal("wrong isolated session/family/transfer distribution", ordinary, dense, sparse, families, denseLinks, sparseLinks, err)
	}
	var engine, columns, indexes string
	if err := conn.QueryRow(ctx, `SELECT version(),
 (SELECT string_agg(c.relname||'.'||a.attname||' '||format_type(a.atttypid,a.atttypmod)||
   CASE WHEN a.attcollation=0 THEN '' ELSE ' COLLATE '||a.attcollation::regcollation::text END,
   E'\n' ORDER BY c.relname,a.attnum)
  FROM pg_attribute a JOIN pg_class c ON c.oid=a.attrelid
  JOIN pg_namespace n ON n.oid=c.relnamespace
  WHERE n.nspname='transfer_reader_plan' AND c.relkind='r' AND a.attnum>0 AND NOT a.attisdropped),
 (SELECT string_agg(pg_get_indexdef(i.indexrelid)||' valid='||i.indisvalid::text,
   E'\n' ORDER BY i.indexrelid)
  FROM pg_index i JOIN pg_class c ON c.oid=i.indrelid
  JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='transfer_reader_plan')`).Scan(&engine, &columns, &indexes); err != nil {
		t.Fatal("inspect measured engine, native column types and usable indexes", err)
	}
	t.Logf("engine=%s native_pgx_mode=%s; synthetic ordinary=%d children=%d families=%d dense_sessions=%d sparse_sessions=%d dense_links=%d sparse_links=%d average_session_row_bytes=%.1f; columns:\n%s\nindexes:\n%s", engine, conn.Conn().Config().DefaultQueryExecMode, ordinary, denseLinks+sparseLinks, families, dense, sparse, denseLinks, sparseLinks, averageRowBytes, columns, indexes)
	t.Log("new transferPairSQL has no predecessor baseline. This measures its incremental primary SELECT with the original 26-column projection and native string/int64/bytea/string/string bindings; scanning uses the native row destinations but deliberately does not decode or authenticate synthetic records. ObserveTransferredSession executes one pair lookup per retained key (1..4), then one repeat of the selected pair around existing source-owner checks; those owner queries, pool acquisition, complete reader/endpoint latency and all write/commit/FK costs are excluded. The normal planner is unforced. One discarded warmup and three warm samples do not establish cold-cache, concurrent-load, churn or production behavior.")

	query := strings.ReplaceAll(transferPairSQL, "@schema@", pgx.Identifier{"transfer_reader_plan"}.Sanitize())
	tests := []struct {
		name, tenant, sessionID, origin, audience string
		keyVersion                                int64
		want                                      int
	}{
		{"dense/present", "plan-dense", "child-000500", "https://transfer.example.test", "service-a", 1, 1},
		{"sparse/present", "plan-sparse", "child-000005", "https://transfer.example.test", "service-a", 1, 1},
		{"dense/absent-digest", "plan-dense", "child-050001", "https://transfer.example.test", "service-a", 1, 0},
		{"sparse/absent-digest", "plan-sparse", "child-050001", "https://transfer.example.test", "service-a", 1, 0},
		{"dense/ordinary-unlinked", "plan-dense", "ordinary-000500", "https://transfer.example.test", "service-a", 1, 0},
		{"sparse/ordinary-unlinked", "plan-sparse", "ordinary-000005", "https://transfer.example.test", "service-a", 1, 0},
		{"dense/wrong-origin", "plan-dense", "child-000500", "https://other.example.test", "service-a", 1, 0},
		{"sparse/wrong-origin", "plan-sparse", "child-000005", "https://other.example.test", "service-a", 1, 0},
		{"dense/wrong-audience", "plan-dense", "child-000500", "https://transfer.example.test", "other-service", 1, 0},
		{"sparse/wrong-audience", "plan-sparse", "child-000005", "https://transfer.example.test", "other-service", 1, 0},
		{"dense/wrong-key-version", "plan-dense", "child-000500", "https://transfer.example.test", "service-a", 2, 0},
		{"sparse/wrong-key-version", "plan-sparse", "child-000005", "https://transfer.example.test", "service-a", 2, 0},
		{"absent-tenant", "plan-absent", "child-000500", "https://transfer.example.test", "service-a", 1, 0},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			digest := sha256.Sum256([]byte(test.tenant + ":" + test.sessionID))
			bindings := []any{test.tenant, test.keyVersion, digest[:], test.origin, test.audience}
			t.Logf("SQL=%s; native_go_types=[%T %T %T %T %T]; synthetic_bindings=[tenant=%s key_version=%d digest=%x origin=%s audience=%s]", query, bindings[0], bindings[1], bindings[2], bindings[3], bindings[4], test.tenant, test.keyVersion, digest, test.origin, test.audience)
			for sample := 0; sample <= 3; sample++ {
				tx, err := conn.Begin(ctx)
				if err != nil {
					t.Fatal(err)
				}
				func() {
					defer func() {
						cleanup, cancel := context.WithTimeout(context.Background(), time.Second)
						defer cancel()
						if err := tx.Rollback(cleanup); err != nil {
							t.Error("rollback bounded transfer read sample", err)
						}
					}()
					if _, err := tx.Exec(ctx, `SET LOCAL statement_timeout='3s'; SET LOCAL lock_timeout='1s'`); err != nil {
						t.Fatal(err)
					}
					started := time.Now()
					rows, err := tx.Query(ctx, query, bindings...)
					if err != nil {
						t.Fatal("execute exact transfer pair query", err)
					}
					returned := 0
					for rows.Next() {
						var pair nativeTransferPair
						if err := rows.Scan(append(pair.child.destinations(), pair.source.destinations()...)...); err != nil {
							rows.Close()
							t.Fatal("scan native transfer projection", err)
						}
						returned++
						if pair.child.storedID != test.sessionID || pair.source.storedID != strings.Replace(test.sessionID, "child-", "ordinary-", 1) || pair.child.storedTenant != test.tenant || pair.source.storedTenant != test.tenant {
							rows.Close()
							t.Fatal("query returned another synthetic pair")
						}
					}
					rows.Close()
					clientQuery := time.Since(started)
					if err := rows.Err(); err != nil || returned != test.want {
						t.Fatalf("returned=%d want=%d: %v", returned, test.want, err)
					}
					var encoded []byte
					started = time.Now()
					if err := tx.QueryRow(ctx, "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) "+query, bindings...).Scan(&encoded); err != nil {
						t.Fatal("measure exact transfer SQL and typed binds", err)
					}
					clientExplain := time.Since(started)
					var plans []struct {
						Plan          adminRevokePairQueryPlan
						PlanningTime  float64 `json:"Planning Time"`
						ExecutionTime float64 `json:"Execution Time"`
					}
					if err := json.Unmarshal(encoded, &plans); err != nil || len(plans) != 1 {
						t.Fatal("decode measured transfer read plan", err)
					}
					plan := plans[0]
					if plan.Plan.ActualRows*plan.Plan.ActualLoops != float64(test.want) {
						t.Fatalf("instrumented query returned another cardinality: %s", encoded)
					}
					nodes := inspectTransferReaderPointPlan(t, plan.Plan)
					// Five keyed child/link/source/family/ancestor probes have no
					// tenant-sized work. Root buffers are inclusive; count once.
					if plan.Plan.SharedHitBlocks+plan.Plan.SharedReadBlocks > 128 {
						t.Fatalf("transfer read exceeded 128 root shared-buffer accesses: %s", encoded)
					}
					if sample != 0 {
						t.Logf("warm_sample=%d returned=%d planning_ms=%g execution_ms=%g client_query=%s client_explain=%s root_shared_hit=%g root_shared_read=%g root_shared_dirtied=%g root_shared_written=%g nodes=%v", sample, returned, plan.PlanningTime, plan.ExecutionTime, clientQuery, clientExplain, plan.Plan.SharedHitBlocks, plan.Plan.SharedReadBlocks, plan.Plan.SharedDirtiedBlocks, plan.Plan.SharedWrittenBlocks, nodes)
						t.Logf("warm_sample=%d exact_json_plan=%s", sample, encoded)
					}
				}()
			}
		})
	}
	t.Run("write at scale", func(t *testing.T) { proveTransferLinkInsertAtScale(t, ctx, conn.Conn()) })
}

func proveTransferLinkInsertAtScale(t *testing.T, ctx context.Context, conn *pgx.Conn) {
	t.Helper()
	// LIKE omitted the transfer table's FKs for the read samples. Restore the
	// exact two FK shapes before measuring write cost on the same corpus.
	if _, err := conn.Exec(ctx, `ALTER TABLE transfer_reader_plan.session_transfer_links
 ADD CONSTRAINT measured_child FOREIGN KEY(tenant_id,child_session_id) REFERENCES transfer_reader_plan.sessions(tenant_id,session_id) ON DELETE CASCADE,
 ADD CONSTRAINT measured_source FOREIGN KEY(tenant_id,source_session_id) REFERENCES transfer_reader_plan.sessions(tenant_id,session_id) ON DELETE CASCADE;
 INSERT INTO transfer_reader_plan.sessions
 (tenant_id,session_id,user_id,family_id,version,family_version,state,digest_version,digest,expires_at,record)
 SELECT tenant_id,'pending-child',user_id,family_id,version,family_version,state,digest_version,
        sha256(convert_to(tenant_id||':pending-child','UTF8')),expires_at,record||jsonb_build_object('SessionID','pending-child')
 FROM transfer_reader_plan.sessions WHERE (tenant_id,session_id) IN (('plan-dense','ordinary-000500'),('plan-sparse','ordinary-000005'));
 ANALYZE transfer_reader_plan.sessions`); err != nil {
		t.Fatal("populate comparable unlinked same-family children and both existing FK paths", err)
	}
	query := transferLinkInsert(pgx.Identifier{"transfer_reader_plan"}.Sanitize())
	t.Logf("SQL=%s; seven native string bindings, two explicit numeric casts; no predecessor write; one VALUES row, existing link indexes and two exact FK primary-key checks", query)
	for _, tc := range []struct{ tenant, source string }{{"plan-dense", "ordinary-000500"}, {"plan-sparse", "ordinary-000005"}} {
		for sample := range 4 {
			func() {
				tx, err := conn.Begin(ctx)
				if err != nil {
					t.Fatal(err)
				}
				defer func() {
					cleanup, cancel := context.WithTimeout(context.Background(), time.Second)
					defer cancel()
					if err := tx.Rollback(cleanup); err != nil {
						t.Error(err)
					}
				}()
				if _, err := tx.Exec(ctx, `SET LOCAL statement_timeout='3s'; SET LOCAL lock_timeout='1s'`); err != nil {
					t.Fatal(err)
				}
				var encoded []byte
				args := []any{tc.tenant, "pending-child", tc.source, "1", "1", "https://transfer.example.test", "service-a"}
				started := time.Now()
				if err := tx.QueryRow(ctx, "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) "+query, args...).Scan(&encoded); err != nil {
					t.Fatal("measure exact link insert with driver bindings", err)
				}
				elapsed := time.Since(started)
				var parsed []struct {
					Plan          adminRevokePairQueryPlan
					ExecutionTime float64 `json:"Execution Time"`
					Triggers      []struct {
						Constraint string `json:"Constraint Name"`
						Calls      int
					}
				}
				if err := json.Unmarshal(encoded, &parsed); err != nil || len(parsed) != 1 || len(parsed[0].Plan.Plans) != 1 ||
					parsed[0].Plan.Plans[0].ActualRows != 1 || len(parsed[0].Triggers) != 2 || parsed[0].Triggers[0].Calls != 1 || parsed[0].Triggers[1].Calls != 1 {
					t.Fatalf("expected one inserted row and both exact FK checks: %s (%v)", encoded, err)
				}
				if sample != 0 {
					t.Logf("tenant=%s warm_sample=%d client_explain=%s execution_ms=%g plan=%s", tc.tenant, sample, elapsed, parsed[0].ExecutionTime, encoded)
				}
			}()
		}
	}
}

func inspectTransferReaderPointPlan(t *testing.T, root adminRevokePairQueryPlan) []string {
	t.Helper()
	var hasIndex func(adminRevokePairQueryPlan) bool
	hasIndex = func(node adminRevokePairQueryPlan) bool {
		if node.Index != "" {
			return true
		}
		for _, child := range node.Plans {
			if hasIndex(child) {
				return true
			}
		}
		return false
	}
	var nodes []string
	sessionProbe := false
	var visit func(adminRevokePairQueryPlan)
	visit = func(node adminRevokePairQueryPlan) {
		examined := (node.ActualRows + node.RemovedFilter + node.RemovedRecheck) * node.ActualLoops
		nodes = append(nodes, fmt.Sprintf("%s relation=%s index=%s rows=%g loops=%g examined=%g", node.NodeType, node.Relation, node.Index, node.ActualRows, node.ActualLoops, examined))
		if node.Relation == "sessions" && hasIndex(node) {
			sessionProbe = true
		}
		if node.ActualLoops > 0 && (node.Relation == "sessions" || node.Relation == "session_transfer_links" || node.Relation == "families") {
			if examined > 4 || node.ActualLoops > 4 || !hasIndex(node) {
				t.Errorf("transfer point read used unbounded/non-indexed relation access: %s relation=%s examined=%g loops=%g", node.NodeType, node.Relation, examined, node.ActualLoops)
			}
		}
		for _, child := range node.Plans {
			visit(child)
		}
	}
	visit(root)
	if !sessionProbe {
		t.Errorf("missing native session index access path: %v", nodes)
	}
	return nodes
}
