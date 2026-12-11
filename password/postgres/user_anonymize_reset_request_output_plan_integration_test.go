//go:build integration

package passwordpostgres

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"strconv"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

// Invoke after snapshot-sensitive native assertions and before disposing of the
// original output. Only the supplied native origin may exercise the update;
// opaque distractors establish query distribution, not recipient/admission proof.
func probeNativeResetRequestOutputPlans(t *testing.T, ctx context.Context, service *ResetService, scope kernel.UserAnonymizeCascadeScope, commandID identity.CommandID, selection kernel.UserAnonymizePasswordResetRequestOutputSelection) {
	t.Helper()
	key, err := base64.RawURLEncoding.DecodeString(string(commandID))
	if err != nil || len(key) != 16 {
		t.Fatal("decode original native reset request", err)
	}
	pool := service.pool.Raw()
	if _, err := pool.Exec(ctx, `WITH corpus AS (
 SELECT decode('f1'||lpad(to_hex(n),30,'0'),'hex') AS command_id,
 CASE WHEN n<=7920 THEN $1 ELSE 'reset-request-plan-sparse' END AS tenant_id,
 CASE WHEN n<=3960 THEN $2 WHEN n<=7920 THEN 'reset-request-plan-sibling-'||n ELSE 'reset-request-plan-user' END AS subject_id,n
 FROM generate_series(1,8000) n
), claims AS (
 INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 SELECT command_id,tenant_id,'identity.password.reset-request',decode(repeat('01',32),'hex'),1,decode('a0','hex') FROM corpus
 RETURNING command_id,tenant_id,purpose
), commands AS (
 INSERT INTO identity.commands(command_id,tenant_id,purpose,state,generation,attempt,lease_owner,lease_until,heartbeat_at,created_at,updated_at,
 result_version,terminal_class,result,terminal_at,command_plan,preparation_profile,preparation_started_generation,preparation_ciphertext_generation,preparation_ciphertext)
 SELECT command_id,tenant_id,purpose,'committed',1,1,command_id,now(),now(),now(),now(),1,'committed',decode('a0','hex'),now(),
 decode(repeat('a0',256),'hex'),2,1,1,decode(repeat('5a',256),'hex') FROM claims
)
INSERT INTO public.capability_identity_one_use(tenant_id,purpose,replay_key_version,replay_digest,capability_id,proof_fingerprint,expires_at,max_uses,
 origin_command_id,origin_fingerprint,origin_generation,subject_id,signed_issued_at,signed_not_before,signing_key_id,payload_digest,created_at)
 SELECT tenant_id,'identity.password.reset-complete',1,sha256(convert_to('reset-request-plan-'||n,'UTF8')),
 'reset-request-plan-'||n,decode(repeat('02',32),'hex'),date_trunc('second',now())+interval '1 hour',1,
 translate(rtrim(encode(command_id,'base64'),'='),'+/','-_'),decode(repeat('01',32),'hex'),1,subject_id,
 date_trunc('second',now()),date_trunc('second',now()),'fixture-key',decode(repeat('03',32),'hex'),date_trunc('second',now())
 FROM corpus;
ANALYZE identity.identity_command_id_claims; ANALYZE identity.commands; ANALYZE public.capability_identity_one_use;`,
		pgx.QueryExecModeSimpleProtocol, string(scope.TenantID), string(scope.UserID)); err != nil {
		t.Fatal("populate unrelated native-schema reset request query corpus", err)
	}
	var engine, columns, indexes string
	var commands, grants, corpus int
	var indexBytes int64
	if err := pool.QueryRow(ctx, `SELECT version(),
 (SELECT string_agg(table_schema||'.'||table_name||'.'||column_name||' '||COALESCE(domain_name,udt_name),', ' ORDER BY table_schema,table_name,ordinal_position)
 FROM information_schema.columns WHERE (table_schema,table_name) IN (('identity','commands'),('identity','identity_command_id_claims'),('public','capability_identity_one_use'))),
 (SELECT string_agg(indexdef,'; ' ORDER BY schemaname,indexname) FROM pg_indexes
 WHERE (schemaname,tablename) IN (('identity','commands'),('identity','identity_command_id_claims'),('public','capability_identity_one_use'))),
 (SELECT count(*) FROM identity.commands),(SELECT count(*) FROM public.capability_identity_one_use),
 (SELECT count(*) FROM public.capability_identity_one_use WHERE capability_id LIKE 'reset-request-plan-%'),
 pg_relation_size('public.capability_password_reset_delivery_origins')`).Scan(&engine, &columns, &indexes, &commands, &grants, &corpus, &indexBytes); err != nil || corpus != 8000 || indexBytes <= 0 {
		t.Fatal("record populated native reset request query context", corpus, err)
	}
	t.Logf("engine=%s columns=%s indexes=%s commands=%d grants=%d origin_index_bytes=%d added_rows=%d dense_same_subject=3960 dense_siblings=3960 sparse_tenant=80 opaque_plan_and_output_bytes=256", engine, columns, indexes, commands, grants, indexBytes, corpus)
	t.Log("New query incremental cost with installed native indexes; no predecessor. Native binary text/bytea bindings, unforced planner, one discarded warmup and three warm samples. Distractors satisfy native schema but do not establish authentic issuance or cleanup. Setup/pool acquisition excluded; no cold-cache, concurrency, commit, full operation latency or production-throughput claim. The guarded update includes trigger time; the matching-origin SELECT separately exposes its indexed work.")

	syntheticKey := func(n uint64) []byte {
		value := make([]byte, 16)
		value[0] = 0xf1
		binary.BigEndian.PutUint64(value[8:], n)
		return value
	}
	codecs := pgtype.NewMap()
	bind := func(args []any) ([][]byte, []uint32, []int16) {
		t.Helper()
		values, oids, formats := make([][]byte, len(args)), make([]uint32, len(args)), make([]int16, len(args))
		for i, arg := range args {
			oids[i], formats[i] = pgtype.TextOID, pgtype.BinaryFormatCode
			if _, ok := arg.([]byte); ok {
				oids[i] = pgtype.ByteaOID
			}
			var err error
			values[i], err = codecs.Encode(oids[i], formats[i], arg, nil)
			if err != nil {
				t.Fatal("encode actual native reset request binding", i, err)
			}
		}
		return values, oids, formats
	}
	begin := func(t *testing.T) pgx.Tx {
		t.Helper()
		tx, err := pool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
			defer cancel()
			_ = tx.Rollback(cleanup)
		})
		if _, err := tx.Exec(ctx, `SET LOCAL statement_timeout='3s'; SET LOCAL lock_timeout='1s'`); err != nil {
			t.Fatal(err)
		}
		return tx
	}
	explain := func(t *testing.T, tx pgx.Tx, sql string, args []any, wantRows int, sample int) {
		t.Helper()
		values, oids, formats := bind(args)
		started := time.Now()
		rows := pgx.RowsFromResultReader(codecs, tx.Conn().PgConn().ExecParams(ctx,
			"EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) "+sql, values, oids, formats, nil))
		wire, err := pgx.CollectOneRow(rows, pgx.RowTo[[]byte])
		elapsed := time.Since(started)
		var plans []struct {
			Plan          resetRequestOutputQueryPlan
			ExecutionTime float64 `json:"Execution Time"`
		}
		if err != nil || json.Unmarshal(wire, &plans) != nil || len(plans) != 1 {
			t.Fatal("decode exact native reset request plan", err)
		}
		root := plans[0].Plan
		if wantRows >= 0 && root.ActualRows*root.ActualLoops != float64(wantRows) {
			t.Fatal("reset request query returned the wrong bounded row count", root.ActualRows, wantRows)
		}
		assertResetRequestOutputPointPlan(t, root)
		if sample == 1 {
			var compact bytes.Buffer
			if err := json.Compact(&compact, wire); err != nil {
				t.Fatal("compact the measured reset plan", err)
			}
			t.Logf("SQL=%s binding_OIDs=%v binary_format=1 plan=%s", strings.Join(strings.Fields(sql), " "), oids, compact.Bytes())
		}
		if sample > 0 {
			t.Logf("warm_sample=%d rows=%g shared_hit=%g shared_read=%g server_ms=%g client_explain=%s", sample, root.ActualRows, root.SharedHit, root.SharedRead, plans[0].ExecutionTime, elapsed)
		}
	}
	for _, variant := range []struct {
		name, tenant, user string
		key                []byte
		matched            int
	}{
		{"native-dense", string(scope.TenantID), string(scope.UserID), key, 1},
		{"sparse", "reset-request-plan-sparse", "reset-request-plan-user", syntheticKey(8000), 1},
		{"missing-command", string(scope.TenantID), string(scope.UserID), syntheticKey(9000), 0},
		{"wrong-subject", string(scope.TenantID), "reset-request-plan-absent-user", key, 0},
		{"foreign-tenant", "reset-request-plan-sparse", string(scope.UserID), key, 0},
	} {
		t.Run("reset-request-plan/"+variant.name, func(t *testing.T) {
			for sample := range 4 {
				tx := begin(t)
				explain(t, tx, resetRequestOutputLockPlanSQL, []any{variant.tenant, variant.key, variant.user}, variant.matched, sample)
				explain(t, tx, resetRequestOutputGrantPlanSQL, []any{variant.tenant, variant.user, variant.key}, variant.matched, sample)
				if err := tx.Rollback(ctx); err != nil {
					t.Fatal(err)
				}
			}
		})
	}
	for _, variant := range []struct {
		name, tenant string
		key          []byte
		matched      int
	}{
		{"native", string(scope.TenantID), key, 1},
		{"sparse", "reset-request-plan-sparse", syntheticKey(8000), 1},
		{"missing", string(scope.TenantID), syntheticKey(9000), 0},
	} {
		t.Run("reset-request-final-plan/"+variant.name, func(t *testing.T) {
			for sample := range 4 {
				tx := begin(t)
				explain(t, tx, resetRequestOutputOriginPlanSQL, []any{variant.tenant, variant.key}, variant.matched, sample)
				explain(t, tx, resetRequestOutputMarkerPlanSQL, []any{variant.tenant, variant.key}, variant.matched, sample)
				if err := tx.Rollback(ctx); err != nil {
					t.Fatal(err)
				}
			}
		})
	}
	t.Run("reset-request-eligible-update-plan", func(t *testing.T) {
		var before string
		const snapshotSQL = `SELECT md5(to_jsonb(c)::text) FROM identity.commands c WHERE tenant_id=$1 AND command_id=$2 AND purpose='identity.password.reset-request'`
		if err := pool.QueryRow(ctx, snapshotSQL, string(scope.TenantID), key).Scan(&before); err != nil {
			t.Fatal(err)
		}
		for sample := range 4 {
			tx := begin(t)
			admitted, err := kernel.LockUserAnonymizeConsumerAdmission(ctx, tx, scope, kernel.UserAnonymizeConsumerSelection{
				ID: "identity/password", Contract: selection.Contract, RetentionPolicyVersion: selection.RetentionPolicyVersion,
			})
			if err != nil || admitted.Held {
				t.Fatal("lock supplied native pending admission for query sample", err)
			}
			explain(t, tx, resetRequestOutputErasePlanSQL, []any{string(scope.TenantID), key, string(scope.CascadeID), strconv.FormatUint(scope.Generation, 10)}, -1, sample)
			var erased bool
			if err := tx.QueryRow(ctx, `SELECT preparation_ciphertext IS NULL AND preparation_ciphertext_generation IS NULL
 AND password_reset_request_output_erased_cascade_id=$3 AND password_reset_request_output_erased_generation=$4::text::numeric
 FROM identity.commands WHERE tenant_id=$1 AND command_id=$2 AND purpose='identity.password.reset-request'`,
				string(scope.TenantID), key, string(scope.CascadeID), strconv.FormatUint(scope.Generation, 10)).Scan(&erased); err != nil || !erased {
				t.Fatal("native guarded query did not stage the exact output disposition", err)
			}
			if err := tx.Rollback(ctx); err != nil {
				t.Fatal(err)
			}
			var after string
			if err := pool.QueryRow(ctx, snapshotSQL, string(scope.TenantID), key).Scan(&after); err != nil || after != before {
				t.Fatal("query sampling changed original native reset custody", err)
			}
		}
	})
}

type resetRequestOutputQueryPlan struct {
	NodeType    string                        `json:"Node Type"`
	Relation    string                        `json:"Relation Name"`
	IndexName   string                        `json:"Index Name"`
	IndexCond   string                        `json:"Index Cond"`
	ActualRows  float64                       `json:"Actual Rows"`
	ActualLoops float64                       `json:"Actual Loops"`
	Removed     float64                       `json:"Rows Removed by Filter"`
	SharedHit   float64                       `json:"Shared Hit Blocks"`
	SharedRead  float64                       `json:"Shared Read Blocks"`
	Plans       []resetRequestOutputQueryPlan `json:"Plans"`
}

func assertResetRequestOutputPointPlan(t *testing.T, root resetRequestOutputQueryPlan) {
	t.Helper()
	var inspect func(resetRequestOutputQueryPlan)
	inspect = func(node resetRequestOutputQueryPlan) {
		if node.Relation != "" && node.NodeType != "ModifyTable" {
			keyed := strings.Contains(node.IndexCond, "tenant_id") && strings.Contains(node.IndexCond, "command_id")
			switch node.Relation {
			case "capability_identity_one_use":
				keyed = node.IndexName == "capability_password_reset_delivery_origins" && keyed && strings.Contains(node.IndexCond, "subject_id")
			case "identity_command_id_claims":
				// The global bytea primary key already bounds this to one claim;
				// tenant/purpose may remain filters instead of index conditions.
				keyed = strings.Contains(node.IndexCond, "command_id")
			case "commands":
				keyed = keyed && strings.Contains(node.IndexCond, "purpose")
			default:
				keyed = false
			}
			indexed := node.NodeType == "Index Scan" || node.NodeType == "Index Only Scan"
			if !indexed || !keyed || node.ActualLoops > 1 || (node.ActualRows+node.Removed)*node.ActualLoops > 1 {
				t.Errorf("reset request query escaped exact keys: relation=%s node=%s index=%s rows=%g removed=%g loops=%g condition=%s", node.Relation, node.NodeType, node.IndexName, node.ActualRows, node.Removed, node.ActualLoops, node.IndexCond)
			}
		}
		for _, child := range node.Plans {
			inspect(child)
		}
	}
	inspect(root)
	if root.SharedHit+root.SharedRead > 128 {
		t.Error("reset request point query exceeded 128 root shared-buffer accesses")
	}
}

// These are the exact private SQL statements in postgres/
// user_anonymize_password_reset_request_output.go. This consumer package cannot
// import unexported statements; keep the mirrors aligned with their owner.
const resetRequestOutputLockPlanSQL = `SELECT
 COALESCE(c.state='committed' AND c.terminal_class='committed',false), c.preparation_ciphertext IS NOT NULL,
 c.command_plan IS NOT NULL,c.preparation_profile,c.preparation_started_generation::text,c.preparation_ciphertext_generation::text,
 c.password_reset_request_output_erased_cascade_id,c.password_reset_request_output_erased_generation::text
 FROM identity.commands c
 WHERE c.tenant_id=$1 AND c.command_id=$2 AND c.purpose='identity.password.reset-request'
 AND EXISTS (SELECT 1 FROM public.capability_identity_one_use g WHERE g.tenant_id=$1 AND g.subject_id=$3
  AND g.purpose='identity.password.reset-complete' AND g.origin_command_id=translate(rtrim(encode($2,'base64'),'='),'+/','-_'))
 FOR UPDATE OF c`

const resetRequestOutputOriginPlanSQL = `SELECT c.safe_fields,c.fingerprint,j.command_plan
 FROM identity.identity_command_id_claims c JOIN identity.commands j USING(command_id,tenant_id,purpose)
 WHERE c.tenant_id=$1 AND c.command_id=$2 AND c.purpose='identity.password.reset-request'
 AND NOT c.retired AND j.state='committed' AND j.terminal_class='committed' AND j.command_plan IS NOT NULL`

const resetRequestOutputErasePlanSQL = `UPDATE identity.commands SET preparation_ciphertext=NULL,preparation_ciphertext_generation=NULL,
 password_reset_request_output_erased_cascade_id=$3,password_reset_request_output_erased_generation=$4::text::numeric
 WHERE tenant_id=$1 AND purpose='identity.password.reset-request' AND command_id=$2 AND state='committed'
 AND preparation_ciphertext IS NOT NULL AND password_reset_request_output_erased_cascade_id IS NULL`

const resetRequestOutputMarkerPlanSQL = `SELECT password_reset_request_output_erased_cascade_id,password_reset_request_output_erased_generation::text
 FROM identity.commands WHERE tenant_id=$1 AND purpose='identity.password.reset-request' AND command_id=$2`

// Standalone form of the migration guard's matching-origin SELECT, replacing
// its PL/pgSQL OLD/admitted_user values with the same native typed bindings.
const resetRequestOutputGrantPlanSQL = `SELECT c.origin_fingerprint,c.origin_generation
  FROM public.capability_identity_one_use c
  WHERE c.tenant_id=$1 AND c.subject_id=$2
  AND c.purpose='identity.password.reset-complete' AND c.subject_id IS NOT NULL AND c.origin_command_id IS NOT NULL
  AND c.origin_command_id=rtrim(translate(encode($3,'base64'),'+/','-_'),'=')
  LIMIT 2 FOR SHARE OF c`
