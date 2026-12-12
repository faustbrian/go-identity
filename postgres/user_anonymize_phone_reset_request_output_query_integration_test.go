//go:build integration

package postgres

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"strconv"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

// Reuse the native custody fixture before its snapshot assertions. The corpus
// and all original-output trials roll back without changing that fixture.
func probeUserAnonymizePhoneResetRequestOutputQueries(t *testing.T, ctx context.Context, pool *database.Pool, scope UserAnonymizeCascadeScope, original, otherPurpose identity.CommandID, selection UserAnonymizePhoneResetRequestOutputSelection) {
	t.Helper()
	key, err := base64.RawURLEncoding.DecodeString(string(original))
	if err != nil || len(key) != 16 {
		t.Fatal("decode native phone request key", err)
	}
	otherKey, err := base64.RawURLEncoding.DecodeString(string(otherPurpose))
	if err != nil {
		t.Fatal(err)
	}
	corpusTx, err := pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rollbackPreparation(corpusTx) }()
	if _, err := corpusTx.Exec(ctx, `SET LOCAL statement_timeout='3s'; SET LOCAL lock_timeout='1s'`); err != nil {
		t.Fatal(err)
	}
	if _, err := corpusTx.Exec(ctx, `WITH claims AS (
 INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 SELECT decode('07'||lpad(to_hex(n),30,'0'),'hex'),CASE WHEN n<=3960 THEN $1 ELSE 'phone-output-query-sparse' END,
 $3,decode(repeat('01',32),'hex'),1,decode('a0','hex') FROM generate_series(1,4000) n
 RETURNING command_id,tenant_id,purpose
)
INSERT INTO identity.commands
 (command_id,tenant_id,purpose,state,generation,attempt,lease_owner,lease_until,heartbeat_at,created_at,updated_at,
 result_version,terminal_class,result,terminal_at,command_plan,preparation_profile,preparation_started_generation,
 preparation_ciphertext_generation,preparation_ciphertext)
SELECT command_id,tenant_id,purpose,'committed',1,1,command_id,now(),now(),now(),now(),
 1,'committed',decode('a0','hex'),now(),decode('a0','hex'),2,1,1,decode(repeat('5a',64),'hex') FROM claims;
INSERT INTO public.capability_identity_one_use
 (tenant_id,purpose,replay_key_version,replay_digest,capability_id,origin_command_id,origin_fingerprint,origin_generation,subject_id)
SELECT CASE WHEN n<=3960 THEN $1 ELSE 'phone-output-query-sparse' END,'identity.phone.password-reset-complete',1,
 decode(lpad(to_hex(n),64,'0'),'hex'),'query-grant-'||n,
 rtrim(translate(encode(decode('07'||lpad(to_hex(n),30,'0'),'hex'),'base64'),'+/','-_'),'='),
 decode(repeat('01',32),'hex'),1,CASE WHEN n<=3960 THEN $2 ELSE 'phone-output-query-user' END
 FROM generate_series(1,4000) n;
ANALYZE identity.commands; ANALYZE identity.identity_command_id_claims;
ANALYZE public.capability_identity_one_use; ANALYZE identity.users;
ANALYZE identity.user_anonymize_cascades; ANALYZE identity.user_anonymize_consumers;`,
		pgx.QueryExecModeSimpleProtocol, string(scope.TenantID), string(scope.UserID), phoneResetRequestOutputPurpose); err != nil {
		t.Fatal("populate native phone output point-query corpus", err)
	}
	var engine, columns, indexes string
	var commands, claims, grants int
	if err := corpusTx.QueryRow(ctx, `SELECT version(),
 (SELECT string_agg(table_schema||'.'||table_name||'.'||column_name||' '||COALESCE(domain_name,udt_name),', '
 ORDER BY table_schema,table_name,ordinal_position) FROM information_schema.columns
 WHERE (table_schema,table_name) IN (('identity','commands'),('identity','identity_command_id_claims'),
 ('identity','users'),('identity','user_anonymize_cascades'),('identity','user_anonymize_consumers'),('public','capability_identity_one_use'))),
 (SELECT string_agg(indexdef,'; ' ORDER BY schemaname,indexname) FROM pg_indexes
 WHERE (schemaname,tablename) IN (('identity','commands'),('identity','identity_command_id_claims'),
 ('identity','users'),('identity','user_anonymize_cascades'),('identity','user_anonymize_consumers'),('public','capability_identity_one_use'))),
 (SELECT count(*) FROM identity.commands),(SELECT count(*) FROM identity.identity_command_id_claims),
 (SELECT count(*) FROM public.capability_identity_one_use)`).Scan(&engine, &columns, &indexes, &commands, &claims, &grants); err != nil || commands != 4002 || claims != 4002 || grants != 4001 {
		t.Fatal("unexpected populated phone output query context", commands, claims, grants, err)
	}
	t.Logf("engine=%s columns=%s indexes=%s commands=%d claims=%d grants=%d added_dense_same_subject=3960 added_sparse_tenant=40 output_bytes=64", engine, columns, indexes, commands, claims, grants)
	t.Log("New statements, no predecessor. Actual source SQL, native binary text/bytea bindings, ordinary planner, one discarded warmup and three warm samples. Setup and pool acquisition excluded. Corpus is uncommitted in one disposable transaction; each trial uses a rolled-back savepoint. Guarded UPDATE and public Stage include installed triggers; trigger subplans below substitute only typed OLD/NEW/local values in the original statements. Tiny admission tables, synthetic unrelated declarations, warm isolated database, no contention/cold-cache/commit-durability/production-scale or full-worker throughput claim. Capability's separate populated real picker proof remains authoritative for discovery/pagination.")

	// PostgreSQL EXPLAIN reports trigger totals, not nested PL/pgSQL plans.
	// Extract its actual statements rather than maintaining a second query.
	admissionAt := strings.Index(phoneResetRequestOutputDispositionSQL, "SELECT a.user_id,k.fingerprint INTO admitted_user,original_fingerprint")
	grantAt := strings.Index(phoneResetRequestOutputDispositionSQL, "FOR origin IN SELECT g.origin_fingerprint,g.origin_generation")
	if admissionAt < 0 || grantAt < 0 {
		t.Fatal("native phone output trigger statements not found")
	}
	admissionSQL, _, found := strings.Cut(phoneResetRequestOutputDispositionSQL[admissionAt:], ";")
	if !found {
		t.Fatal("native admission statement is unterminated")
	}
	admissionSQL = strings.NewReplacer(" INTO admitted_user,original_fingerprint", "", "OLD.tenant_id", "$1::text", "OLD.command_id", "$2::bytea", "OLD.purpose", "$5::text", "NEW.phone_reset_request_output_erased_cascade_id", "$3::text", "NEW.phone_reset_request_output_erased_generation", "$4::text::numeric").Replace(admissionSQL)
	grantSQL, _, found := strings.Cut(phoneResetRequestOutputDispositionSQL[grantAt+len("FOR origin IN "):], "\n LOOP")
	if !found {
		t.Fatal("native grant statement is unterminated")
	}
	grantSQL = strings.NewReplacer("OLD.tenant_id", "$1::text", "OLD.command_id", "$2::bytea", "admitted_user", "$3::text").Replace(grantSQL)

	begin := func(t *testing.T) pgx.Tx {
		t.Helper()
		tx, err := corpusTx.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = rollbackPreparation(tx) })
		if _, err := tx.Exec(ctx, `SET LOCAL statement_timeout='3s'; SET LOCAL lock_timeout='1s'`); err != nil {
			t.Fatal(err)
		}
		return tx
	}
	codecs := pgtype.NewMap()
	probe := func(t *testing.T, sql string, args []any, want int, write bool) {
		t.Helper()
		values, oids, formats, err := encodeWorkParameters(codecs, args)
		if err != nil {
			t.Fatal(err)
		}
		t.Logf("SQL=%s binding_OIDs=%v binding_formats=%v", sql, oids, formats)
		for sample := range 4 {
			tx := begin(t)
			started := time.Now()
			rows := pgx.RowsFromResultReader(codecs, tx.Conn().PgConn().ExecParams(ctx, "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) "+sql, values, oids, formats, nil))
			wire, err := pgx.CollectOneRow(rows, pgx.RowTo[[]byte])
			explainElapsed := time.Since(started)
			var plans []scimStandaloneMappingPlan
			if err != nil || json.Unmarshal(wire, &plans) != nil || len(plans) != 1 {
				t.Fatal("decode actual phone output query plan", err)
			}
			plan := plans[0]
			assertPhoneResetRequestOutputQueryBound(t, plan.Plan)
			// The first execution can initialize PL/pgSQL and catalog caches.
			// Preserve that separate cost; the declared warm-work bound applies
			// only after the discarded warmup, never instead of row/loop bounds.
			if sample == 0 {
				t.Logf("discarded_warmup_server_ms=%g client_explain=%s root_shared_hit=%g root_shared_read=%g", plan.ExecutionTime, explainElapsed, plan.Plan.SharedHits, plan.Plan.SharedReads)
				if write && want == 1 {
					t.Logf("first_use_guarded_update_plan=%s", wire)
				}
			} else if plan.Plan.SharedHits+plan.Plan.SharedReads > 256 {
				t.Error("warm phone output point query exceeded 256 root shared-buffer accesses")
			}
			if !write && plan.Plan.ActualRows*plan.Plan.ActualLoops != float64(want) {
				t.Fatal("phone output query selected another scope", plan.Plan.ActualRows, want)
			}
			if err := tx.Rollback(ctx); err != nil {
				t.Fatal(err)
			}
			tx = begin(t)
			started = time.Now()
			actual := 0
			if write {
				tag, err := tx.Conn().PgConn().ExecParams(ctx, sql, values, oids, formats, nil).Close()
				if err != nil {
					t.Fatal("execute guarded original phone output update", err)
				}
				actual = int(tag.RowsAffected())
			} else {
				rows := pgx.RowsFromResultReader(codecs, tx.Conn().PgConn().ExecParams(ctx, sql, values, oids, formats, nil))
				for rows.Next() {
					if _, err := rows.Values(); err != nil {
						t.Fatal(err)
					}
					actual++
				}
				if err := rows.Err(); err != nil {
					t.Fatal(err)
				}
			}
			elapsed := time.Since(started)
			if actual != want {
				t.Fatal("actual phone output query changed or returned another scope", actual, want)
			}
			if err := tx.Rollback(ctx); err != nil {
				t.Fatal(err)
			}
			if sample == 1 {
				t.Logf("first_warm_plan=%s", wire)
			}
			if sample > 0 {
				t.Logf("warm_sample=%d returned_or_changed=%d server_ms=%g client_explain=%s actual_query_client=%s root_shared_hit=%g root_shared_read=%g", sample, actual, plan.ExecutionTime, explainElapsed, elapsed, plan.Plan.SharedHits, plan.Plan.SharedReads)
			}
		}
	}
	syntheticKey := func(ordinal uint64) []byte {
		value := make([]byte, 16)
		value[0] = 7
		binary.BigEndian.PutUint64(value[8:], ordinal)
		return value
	}
	for _, variant := range []struct {
		name, tenant, user string
		key                []byte
		want               int
	}{
		{"dense-original", string(scope.TenantID), string(scope.UserID), key, 1},
		{"sparse-original", "phone-output-query-sparse", "phone-output-query-user", syntheticKey(4000), 1},
		{"missing-command", string(scope.TenantID), string(scope.UserID), syntheticKey(5000), 0},
		{"other-purpose", string(scope.TenantID), string(scope.UserID), otherKey, 0},
		{"other-tenant", "phone-output-query-sparse", string(scope.UserID), key, 0},
		{"other-subject", string(scope.TenantID), "phone-output-query-other-user", key, 0},
	} {
		t.Run("point-lock/"+variant.name, func(t *testing.T) {
			probe(t, lockUserAnonymizePhoneResetRequestOutputSQL, []any{variant.tenant, variant.key, variant.user}, variant.want, false)
		})
		// The claim/plan read is intentionally subject-independent; the owning
		// validator decodes the retained binding before admitting this subject.
		if variant.name != "other-subject" {
			t.Run("claim-plan/"+variant.name, func(t *testing.T) {
				probe(t, readPhoneResetRequestOutputOriginSQL, []any{variant.tenant, variant.key}, variant.want, false)
			})
		}
		t.Run("trigger-grant/"+variant.name, func(t *testing.T) {
			probe(t, grantSQL, []any{variant.tenant, variant.key, variant.user}, variant.want, false)
		})
		t.Run("retained-grant/"+variant.name, func(t *testing.T) {
			probe(t, readPhoneResetRequestOutputGrantSQL, []any{variant.tenant, variant.user, base64.RawURLEncoding.EncodeToString(variant.key)}, variant.want, false)
		})
	}
	generation := strconv.FormatUint(scope.Generation, 10)
	for _, variant := range []struct {
		name, tenant string
		key          []byte
		want         int
	}{
		{"original", string(scope.TenantID), key, 1},
		{"absent", string(scope.TenantID), syntheticKey(5000), 0},
		{"other-tenant", "phone-output-query-sparse", key, 0},
		{"other-purpose", string(scope.TenantID), otherKey, 0},
	} {
		args := []any{variant.tenant, variant.key, string(scope.CascadeID), generation}
		t.Run("guarded-update/"+variant.name, func(t *testing.T) {
			probe(t, eraseUserAnonymizePhoneResetRequestOutputSQL, args, variant.want, true)
		})
		t.Run("trigger-admission/"+variant.name, func(t *testing.T) {
			probe(t, admissionSQL, append(args, phoneResetRequestOutputPurpose), variant.want, false)
		})
	}
	t.Run("native-stage", func(t *testing.T) {
		for sample := range 4 {
			tx := begin(t)
			started := time.Now()
			got, err := StageUserAnonymizePhoneResetRequestOutputErasure(ctx, tx, scope, original, selection)
			elapsed := time.Since(started)
			if err != nil || got.Status != UserAnonymizePhoneResetRequestOutputStaged {
				t.Fatal("native phone output operation failed", got.Status, err)
			}
			if err := tx.Rollback(ctx); err != nil {
				t.Fatal(err)
			}
			if sample > 0 {
				t.Logf("warm_sample=%d actual_stage_client=%s status=staged rollback=true", sample, elapsed)
			}
		}
	})
	if err := corpusTx.Rollback(ctx); err != nil {
		t.Fatal("restore native custody fixture after query trials", err)
	}
}

func assertPhoneResetRequestOutputQueryBound(t *testing.T, root scimStandaloneMappingPlanNode) {
	t.Helper()
	var inspect func(scimStandaloneMappingPlanNode)
	inspect = func(node scimStandaloneMappingPlanNode) {
		if node.Relation != "" && node.NodeType != "ModifyTable" {
			work := (node.ActualRows + node.Removed) * node.ActualLoops
			switch node.Relation {
			case "commands", "identity_command_id_claims", "capability_identity_one_use":
				indexed := node.NodeType == "Index Scan" || node.NodeType == "Index Only Scan"
				if !indexed || node.IndexCond == "" || work > 2 || node.ActualLoops > 1 {
					t.Errorf("phone output probe escaped point access: relation=%s node=%s index=%s rows=%g removed=%g loops=%g", node.Relation, node.NodeType, node.IndexName, node.ActualRows, node.Removed, node.ActualLoops)
				}
			case "users", "user_anonymize_cascades", "user_anonymize_consumers":
				if work > 28 || node.ActualLoops > 1 {
					t.Errorf("tiny admission fixture exceeded its 28-row consumer bound: %+v", node)
				}
			default:
				t.Errorf("unexpected native phone output relation %s", node.Relation)
			}
		}
		for _, child := range node.Plans {
			inspect(child)
		}
	}
	inspect(root)
}
