//go:build integration

package passwordpostgres

import (
	"context"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

// Opaque retained grants establish distribution and query cost only. Native
// issuance, consumer admission and output custody are proved by the caller's
// separate genuine reset fixture. All corpus changes belong to this rollback.
func probeNativeResetRequestOriginPlans(t *testing.T, ctx context.Context, service *ResetService, scope kernel.UserAnonymizeCascadeScope) {
	t.Helper()
	tx, err := service.pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal("begin isolated reset origin query corpus", err)
	}
	defer func() {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
		defer cancel()
		_ = tx.Rollback(cleanup)
	}()
	if _, err := tx.Exec(ctx, `SET LOCAL statement_timeout='5s'; SET LOCAL lock_timeout='1s'`); err != nil {
		t.Fatal("bound reset origin query corpus", err)
	}
	if _, err := tx.Exec(ctx, `WITH corpus AS (
 SELECT n,translate(rtrim(encode(decode('f3'||lpad(to_hex(n),30,'0'),'hex'),'base64'),'='),'+/','-_') AS origin,
 CASE WHEN n<=12288 THEN 'reset-origin-plan-dense' ELSE 'reset-origin-plan-sparse' END AS tenant,
 CASE WHEN n<=8192 OR n IN (12289,16384) THEN $1 ELSE 'reset-origin-plan-sibling-'||n END AS subject,
 CASE WHEN n BETWEEN 4097 AND 8192 THEN 'identity.phone.password-reset-complete' ELSE 'identity.password.reset-complete' END AS purpose
 FROM generate_series(1,16384) n
)
INSERT INTO public.capability_identity_one_use(tenant_id,purpose,replay_key_version,replay_digest,capability_id,proof_fingerprint,expires_at,max_uses,
 state,origin_command_id,origin_fingerprint,origin_generation,subject_id,signed_issued_at,signed_not_before,signing_key_id,payload_digest,created_at)
 SELECT tenant,purpose,1,sha256(convert_to('reset-origin-plan-'||n,'UTF8')),'reset-origin-plan-'||n,
 decode(repeat('02',32),'hex'),date_trunc('second',now())+interval '1 hour',1,
 CASE WHEN n%2=0 THEN 'expired' ELSE 'issued' END,origin,decode(repeat('01',32),'hex'),1,subject,
 date_trunc('second',now()),date_trunc('second',now()),'fixture-key',decode(repeat('03',32),'hex'),date_trunc('second',now())
 FROM corpus;
ANALYZE public.capability_identity_one_use;`, pgx.QueryExecModeSimpleProtocol, string(scope.UserID)); err != nil {
		t.Fatal("populate mixed native-schema reset grant corpus", err)
	}
	var ready bool
	if err := tx.QueryRow(ctx, userAnonymizePasswordResetRequestOriginsIndexReadySQL).Scan(&ready); err != nil || !ready {
		t.Fatal("existing exact native reset origin index is not ready", err)
	}
	var engine, columns, indexes string
	var grants, corpus int
	var indexBytes int64
	if err := tx.QueryRow(ctx, `SELECT version(),
 (SELECT string_agg(column_name||' '||COALESCE(domain_name,udt_name)||COALESCE(' COLLATE '||collation_name,''),', ' ORDER BY ordinal_position)
 FROM information_schema.columns WHERE table_schema='public' AND table_name='capability_identity_one_use'),
 (SELECT string_agg(indexdef,'; ' ORDER BY indexname) FROM pg_indexes WHERE schemaname='public' AND tablename='capability_identity_one_use'),
 (SELECT count(*) FROM public.capability_identity_one_use),
 (SELECT count(*) FROM public.capability_identity_one_use WHERE tenant_id IN ('reset-origin-plan-dense','reset-origin-plan-sparse')),
 pg_relation_size('public.capability_password_reset_delivery_origins')`).Scan(&engine, &columns, &indexes, &grants, &corpus, &indexBytes); err != nil || corpus != 16384 || indexBytes <= 0 {
		t.Fatal("record populated reset origin query context", corpus, err)
	}
	t.Logf("engine=%s columns=%s indexes=%s native_grants=%d synthetic_grants=%d index_bytes=%d dense_target=4096 dense_other_purpose=4096 dense_siblings=4096 sparse_tenant=4096 sparse_target=2 half_expired=true", engine, columns, indexes, grants, corpus, indexBytes)
	for sample := range 4 {
		started := time.Now()
		var wire []byte
		if err := tx.QueryRow(ctx, "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) "+userAnonymizePasswordResetRequestOriginsIndexReadySQL).Scan(&wire); err != nil {
			t.Fatal("measure exact reset origin readiness probe", err)
		}
		elapsed := time.Since(started)
		var plans []struct {
			Plan      resetRequestOutputQueryPlan
			Execution float64 `json:"Execution Time"`
		}
		if err := json.Unmarshal(wire, &plans); err != nil || len(plans) != 1 || plans[0].Plan.ActualRows != 1 {
			t.Fatal("decode reset origin readiness probe plan", err)
		}
		root := plans[0].Plan
		if root.SharedHit+root.SharedRead > 128 {
			t.Fatal("reset origin readiness probe exceeded isolated catalog bound", root.SharedHit, root.SharedRead)
		}
		if sample > 0 {
			t.Logf("readiness_warm_sample=%d parameters=none shared_hit=%g shared_read=%g server_ms=%g client_explain=%s plan=%s", sample, root.SharedHit, root.SharedRead, plans[0].Execution, elapsed, wire)
		}
	}

	statement, err := tx.Conn().Prepare(ctx, "", userAnonymizePasswordResetRequestOriginsSQL)
	if err != nil {
		t.Fatal("prepare exact production reset origin query", err)
	}
	wantOIDs := []uint32{pgtype.TextOID, pgtype.TextOID, pgtype.TextOID, pgtype.Int8OID}
	if !reflect.DeepEqual(statement.ParamOIDs, wantOIDs) {
		t.Fatal("production reset origin bindings are not native text/text/text/limit", statement.ParamOIDs)
	}
	t.Logf("production_SQL=%s Go_bindings=string,string,string,int32 native_parameter_OIDs=%v; empty non-NULL text begins the seek", strings.Join(strings.Fields(statement.SQL), " "), statement.ParamOIDs)

	ordered := func(tenant, subject string) []string {
		t.Helper()
		rows, err := tx.Query(ctx, `SELECT origin_command_id FROM public.capability_identity_one_use
 WHERE tenant_id=$1 AND subject_id=$2 AND purpose='identity.password.reset-complete'
 ORDER BY origin_command_id`, tenant, subject)
		if err != nil {
			t.Fatal("read known fixture's PostgreSQL text order", err)
		}
		ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			t.Fatal("collect known fixture's PostgreSQL text order", err)
		}
		for _, id := range ids {
			if _, err := identity.ParseCommandID(id); err != nil {
				t.Fatal("fixture origin is not canonical", err)
			}
		}
		return ids
	}
	target := string(scope.UserID)
	dense := ordered("reset-origin-plan-dense", target)
	sparse := ordered("reset-origin-plan-sparse", target)
	sibling := ordered("reset-origin-plan-dense", "reset-origin-plan-sibling-8193")
	if len(dense) != 4096 || len(sparse) != 2 || len(sibling) != 1 {
		t.Fatal("wrong native reset origin fixture distribution", len(dense), len(sparse), len(sibling))
	}
	cases := []struct {
		name, tenant, subject, cursor string
		fetch                         int32
		want                          []string
	}{
		{"dense-first", "reset-origin-plan-dense", target, "", 33, dense[:33]},
		{"dense-minimum-page", "reset-origin-plan-dense", target, "", 2, dense[:2]},
		{"dense-deep", "reset-origin-plan-dense", target, dense[2047], 33, dense[2048:2081]},
		{"dense-tail", "reset-origin-plan-dense", target, dense[4089], 33, dense[4090:]},
		{"dense-exhausted-with-other-purpose-noise", "reset-origin-plan-dense", target, dense[4095], 33, nil},
		{"sparse-first", "reset-origin-plan-sparse", target, "", 33, sparse},
		{"sparse-next", "reset-origin-plan-sparse", target, sparse[0], 2, sparse[1:]},
		{"sparse-exhausted", "reset-origin-plan-sparse", target, sparse[1], 33, nil},
		{"same-tenant-sibling", "reset-origin-plan-dense", "reset-origin-plan-sibling-8193", "", 33, sibling},
		{"no-subject", "reset-origin-plan-dense", "reset-origin-plan-absent", "", 33, nil},
		{"no-tenant", "reset-origin-plan-absent", target, "", 33, nil},
	}
	codecs := pgtype.NewMap()
	for _, test := range cases {
		t.Run("reset-request-origin-plan/"+test.name, func(t *testing.T) {
			args := []any{test.tenant, test.subject, test.cursor, test.fetch}
			values := make([][]byte, len(args))
			formats := make([]int16, len(args))
			for i, arg := range args {
				formats[i] = pgtype.BinaryFormatCode
				// TextCodec appends to this buffer. A nil buffer stays nil for
				// the empty cursor, which ExecParams sends as SQL NULL rather
				// than native non-NULL empty text (pgx pgtype/text.go, pgproto3/bind.go).
				values[i], err = codecs.Encode(statement.ParamOIDs[i], formats[i], arg, []byte{})
				if err != nil {
					t.Fatal("encode actual production reset origin binding", i, err)
				}
				if values[i] == nil {
					t.Fatal("non-NULL production binding became SQL NULL", i)
				}
			}
			for sample := range 4 {
				started := time.Now()
				rows, err := tx.Query(ctx, userAnonymizePasswordResetRequestOriginsSQL, args...)
				if err != nil {
					t.Fatal("execute exact production reset origin query", err)
				}
				got, err := pgx.CollectRows(rows, pgx.RowTo[string])
				directElapsed := time.Since(started)
				if err != nil || len(got) != len(test.want) {
					t.Fatal("wrong bounded origin result", len(got), len(test.want), err)
				}
				for i := range got {
					if got[i] != test.want[i] {
						t.Fatal("origin result changed native text order or exact subject")
					}
				}
				started = time.Now()
				planRows := pgx.RowsFromResultReader(codecs, tx.Conn().PgConn().ExecParams(ctx,
					"EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) "+userAnonymizePasswordResetRequestOriginsSQL,
					values, statement.ParamOIDs, formats, nil))
				wire, err := pgx.CollectOneRow(planRows, pgx.RowTo[[]byte])
				explainElapsed := time.Since(started)
				var plans []struct {
					Plan      resetRequestOutputQueryPlan
					Execution float64 `json:"Execution Time"`
					Planning  float64 `json:"Planning Time"`
				}
				if err != nil || json.Unmarshal(wire, &plans) != nil || len(plans) != 1 {
					t.Fatal("decode native reset origin plan", err)
				}
				root := plans[0].Plan
				if root.ActualRows*root.ActualLoops != float64(len(test.want)) {
					t.Fatal("plan returned an incorrect candidate count", root.ActualRows, len(test.want))
				}
				assertPasswordResetRequestOriginSeek(t, root, test.fetch)
				if sample > 0 {
					t.Logf("case=%s warm_sample=%d returned=%d fetch=%d shared_hit=%g shared_read=%g server_ms=%g planning_ms=%g direct_query=%s client_explain=%s plan=%s", test.name, sample, len(got), test.fetch, root.SharedHit, root.SharedRead, plans[0].Execution, plans[0].Planning, directElapsed, explainElapsed, wire)
				}
			}
		})
	}
	t.Log("New query incremental cost with the existing installed Capability index, normal unforced planner, native binary driver bindings, one discarded warmup and three warm samples. Corpus setup and connection acquisition excluded. The direct read measures only one candidate query; readiness is measured separately. Admission, hold, transaction completion and output erasure remain separate native fixture proof. No cold-cache, concurrent-load or production-throughput claim; opaque grants are not authentic reset issuance.")
	if err := tx.Rollback(ctx); err != nil {
		t.Fatal("rollback all synthetic reset origin grants", err)
	}
}

func assertPasswordResetRequestOriginSeek(t *testing.T, root resetRequestOutputQueryPlan, fetch int32) {
	t.Helper()
	found := false
	var inspect func(resetRequestOutputQueryPlan)
	inspect = func(node resetRequestOutputQueryPlan) {
		if node.NodeType == "Sort" || node.NodeType == "Seq Scan" || node.Removed != 0 {
			t.Errorf("reset origin query lost its direct ordered seek: node=%s removed=%g", node.NodeType, node.Removed)
		}
		if node.Relation != "" {
			indexed := node.NodeType == "Index Scan" || node.NodeType == "Index Only Scan"
			keyed := strings.Contains(node.IndexCond, "tenant_id") && strings.Contains(node.IndexCond, "subject_id") && strings.Contains(node.IndexCond, "origin_command_id >")
			if node.Relation != "capability_identity_one_use" || !indexed || !keyed || node.IndexName != "capability_password_reset_delivery_origins" || node.ActualLoops > 1 || (node.ActualRows+node.Removed)*node.ActualLoops > float64(fetch) {
				t.Errorf("reset origin query escaped exact scope/cursor bound: relation=%s node=%s index=%s rows=%g removed=%g loops=%g condition=%s", node.Relation, node.NodeType, node.IndexName, node.ActualRows, node.Removed, node.ActualLoops, node.IndexCond)
			}
			found = true
		}
		for _, child := range node.Plans {
			inspect(child)
		}
	}
	inspect(root)
	if !found {
		t.Error("reset origin query did not examine the installed native origin index")
	}
	// This isolated 33-key maximum page includes index descent and heap reads;
	// it is a fixture regression bound, not a production capacity guarantee.
	if root.SharedHit+root.SharedRead > 128 {
		t.Error("reset origin page exceeded 128 root shared-buffer accesses")
	}
}
