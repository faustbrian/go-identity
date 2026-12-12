//go:build integration

package postgres

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

// The unchanged observer witness already measures the exact shared cutoff
// catalog probe. These new measurements cover the retirement statements and
// actual immediate/deferred guard invocation, not Password cryptography,
// provider delivery, cold-cache/durability cost or concurrent lock waiting.
func TestUserAnonymizePhoneResetRequestHistoricalInputRetirementQueriesAtScale(t *testing.T) {
	for _, distribution := range []struct {
		name       string
		percentage int32
	}{{"dense", 99}, {"sparse", 1}} {
		t.Run(distribution.name, func(t *testing.T) {
			f := historicalPhoneRetirementNativeDatabase(t)
			populateHistoricalPhoneRetirementQueryNeighbors(t, f, distribution.percentage)
			// The native fixture's 30-second creation context must not include
			// constructing 168,000 indexed/FK-checked consumer rows. Measurements
			// receive a fresh finite context and retain their original SQL limits.
			measurement, stop := context.WithTimeout(t.Context(), 30*time.Second)
			defer stop()
			f.ctx = measurement
			var engine, indexes string
			if err := f.pool.Raw().QueryRow(f.ctx, `SELECT version(),string_agg(indexdef,'; ' ORDER BY tablename,indexname)
 FROM pg_indexes WHERE schemaname='identity' AND tablename IN ('request_key_mappings','request_key_namespaces',
 'identity_command_id_claims','commands','users','user_anonymize_cascades','user_anonymize_consumers')`).Scan(&engine, &indexes); err != nil {
				t.Fatal(err)
			}
			t.Logf("engine=%s indexes=%s; one exact pre-cutoff native legacy target; 6000 neighboring immutable mappings/committed admissions and complete native consumer manifests; target tenant share=%d percent; unrelated neighboring routes avoid inventing post-cutoff legacy custody", engine, indexes, distribution.percentage)
			t.Log("New query incremental cost, no predecessor. Native bytea/string/uint32/bool bindings under custom and generic parameter plans; one discarded warmup and three warm rollback-isolated EXPLAIN ANALYZE samples. Actual claim INSERT and mapping UPDATE execute their native triggers; deferred closure is explicitly timed inside the transaction before rollback. The exact internal guard SELECT is separately inspected with only named bytea parameters substituted. No new index or runtime authority is introduced.")
			guardSQL := historicalPhoneRetirementGuardQuery(t)
			for _, mode := range []string{"force_custom_plan", "force_generic_plan"} {
				for sample := range 4 {
					func() {
						tx, err := f.pool.Raw().Begin(f.ctx)
						if err != nil {
							t.Fatal(err)
						}
						defer func() { _ = rollbackPreparation(tx) }()
						if _, err := tx.Exec(f.ctx, "SET LOCAL plan_cache_mode="+mode+`; SET LOCAL statement_timeout='2s'; SET LOCAL lock_timeout='1s'`); err != nil {
							t.Fatal(err)
						}
						probe := func(name, sql string, args []any, rows float64, mapping bool) {
							t.Helper()
							plan, raw, elapsed, types, oids := probeHistoricalPhoneRetirementQuery(t, f.ctx, tx, sql, args)
							if plan.Rows != rows || plan.Loops != 1 {
								t.Fatalf("%s selected unexpected rows: %s", name, raw)
							}
							assertHistoricalPhoneRetirementPointAccess(t, plan)
							if mapping && !boundedHistoricalPhoneInputPointPlan(plan, rows == 1) {
								t.Fatalf("%s lost the existing global command-ID point access: %s", name, raw)
							}
							if sample != 0 {
								t.Logf("mode=%s sample=%d name=%s SQL=%s typed_bindings=%v native_OIDs=%v client_explain=%s plan=%s", mode, sample, name, sql, types, oids, elapsed, raw)
							}
						}
						admissionArgs := []any{string(f.scope.TenantID), string(f.scope.CascadeID), strconv.FormatUint(f.scope.Generation, 10), string(f.scope.UserID), strconv.FormatUint(f.selection.RetentionPolicyVersion, 10), f.selection.Contract.Version, f.selection.Contract.Fingerprint[:]}
						probe("admission-key", historicalPhoneRetirementAdmissionKeySQL, admissionArgs, 1, false)
						foreign := append([]any(nil), admissionArgs...)
						foreign[3] = "other-subject"
						probe("foreign-subject-admission-key", historicalPhoneRetirementAdmissionKeySQL, foreign, 0, false)
						// PK arbitration precedes admission/root and mapping locks,
						// exactly as it does in the public staging operation.
						probe("insert-permanent-refusal", insertHistoricalPhoneRetirementClaimSQL, []any{f.key, f.marker}, 0, false)
						probe("lock-permanent-refusal", lockHistoricalPhoneRetirementClaimSQL, []any{f.key}, 1, false)
						admitted, err := LockUserAnonymizeConsumerAdmission(f.ctx, tx, f.scope, UserAnonymizeConsumerSelection{ID: passwordOutputConsumer, Contract: f.selection.Contract, RetentionPolicyVersion: f.selection.RetentionPolicyVersion})
						if err != nil || admitted.Held {
							t.Fatal("retain real native admission locks for guarded statement measurements", err)
						}
						probe("lock-original-input", lockHistoricalPhoneRetirementMappingSQL, []any{f.key, string(f.scope.TenantID), f.coordinator.requestKeys.Namespace, true}, 1, true)
						probe("foreign-tenant-original-input", lockHistoricalPhoneRetirementMappingSQL, []any{f.key, "retirement-query-absent", f.coordinator.requestKeys.Namespace, true}, 0, true)
						missing := make([]byte, 16)
						missing[0] = 0xf0
						probe("missing-original-input", lockHistoricalPhoneRetirementMappingSQL, []any{missing, string(f.scope.TenantID), f.coordinator.requestKeys.Namespace, true}, 0, true)
						// This is the exact body of the native SQL guard owner, not
						// a simplified replacement for its actual function call.
						probe("guard-admission-joins", guardSQL, []any{f.key, f.marker}, 1, false)
						foreignMarker := make([]byte, 16)
						foreignMarker[0] = 0x71
						probe("foreign-marker-guard-joins", guardSQL, []any{f.key, foreignMarker}, 1, false)
						var allowed bool
						if err := tx.QueryRow(f.ctx, `SELECT identity.phone_historical_preparation_admitted($1,$2)`, f.key, f.marker).Scan(&allowed); err != nil || !allowed {
							t.Fatal("actual guard function rejected exact retained admission", err)
						}
						probe("erase-original-input", eraseHistoricalPhoneRetirementInputSQL, []any{f.key, f.marker, string(f.scope.TenantID)}, 0, false)
						started := time.Now()
						if _, err := tx.Exec(f.ctx, `SET CONSTRAINTS identity.phone_historical_preparation_retirement_requires_erasure IMMEDIATE`); err != nil {
							t.Fatal("actual deferred guard did not close the same native disposition", err)
						}
						deferredElapsed := time.Since(started)
						assertHistoricalPhoneRetirementNativeStaged(t, f.ctx, tx, f.key, f.marker)
						probe("disposed-retry-projection", lockHistoricalPhoneRetirementMappingSQL, []any{f.key, string(f.scope.TenantID), f.coordinator.requestKeys.Namespace, false}, 1, true)
						probe("deferred-guard-admission-joins", guardSQL, []any{f.key, f.marker}, 1, false)
						if sample != 0 {
							t.Logf("mode=%s sample=%d actual_deferred_guard_client=%s; INSERT/UPDATE trigger timings are in their EXPLAIN records; transaction rolled back, no durability or irreversible disposition inferred", mode, sample, deferredElapsed)
						}
					}()
					func() {
						tx, err := f.pool.Raw().Begin(f.ctx)
						if err != nil {
							t.Fatal(err)
						}
						defer func() { _ = rollbackPreparation(tx) }()
						if _, err := tx.Exec(f.ctx, "SET LOCAL plan_cache_mode="+mode+`; SET LOCAL statement_timeout='2s'; SET LOCAL lock_timeout='1s'`); err != nil {
							t.Fatal(err)
						}
						started := time.Now()
						got, err := f.coordinator.StageUserAnonymizePhoneResetRequestHistoricalInputRetirement(f.ctx, tx, f.scope, f.selection, f.original, f.owner)
						stagingElapsed := time.Since(started)
						if err != nil || got != UserAnonymizePhoneResetRequestHistoricalInputRetirementStaged {
							t.Fatal("measure actual native staging operation", got, err)
						}
						started = time.Now()
						if _, err := tx.Exec(f.ctx, `SET CONSTRAINTS identity.phone_historical_preparation_retirement_requires_erasure IMMEDIATE`); err != nil {
							t.Fatal("close actual native staging operation", err)
						}
						closureElapsed := time.Since(started)
						assertHistoricalPhoneRetirementNativeStaged(t, f.ctx, tx, f.key, f.marker)
						if sample != 0 {
							t.Logf("mode=%s sample=%d actual_public_stage_client=%s actual_deferred_closure_client=%s; excludes pool acquisition, cold cache, commit/durability and competing load", mode, sample, stagingElapsed, closureElapsed)
						}
					}()
				}
			}
		})
	}
}

func historicalPhoneRetirementGuardQuery(t *testing.T) string {
	t.Helper()
	_, body, found := strings.Cut(historicalPhoneRetirementMigrationSQL(), "AS $phone_admitted$\n")
	if !found {
		t.Fatal("native retirement guard query was not found")
	}
	body, _, found = strings.Cut(body, "$phone_admitted$;")
	if !found {
		t.Fatal("native retirement guard query was unterminated")
	}
	return strings.NewReplacer("=original", "=$1", "=marker", "=$2").Replace(body)
}

func probeHistoricalPhoneRetirementQuery(t *testing.T, ctx context.Context, tx pgx.Tx, sql string, args []any) (phonePreparationRootPlanNode, []byte, time.Duration, []string, []uint32) {
	t.Helper()
	statement, err := tx.Conn().Prepare(ctx, "", sql)
	if err != nil || len(statement.ParamOIDs) != len(args) {
		t.Fatal("prepare exact native retirement statement", err)
	}
	codecs := pgtype.NewMap()
	types := make([]string, len(args))
	for i, arg := range args {
		types[i] = fmt.Sprintf("%T", arg)
		if _, err := codecs.Encode(statement.ParamOIDs[i], pgtype.BinaryFormatCode, arg, nil); err != nil {
			t.Fatal("encode actual native retirement driver binding", i, err)
		}
	}
	var raw []byte
	started := time.Now()
	if err := tx.QueryRow(ctx, "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) "+sql, args...).Scan(&raw); err != nil {
		t.Fatal("measure exact native retirement statement", err)
	}
	elapsed := time.Since(started)
	var plans []struct{ Plan phonePreparationRootPlanNode }
	if err := json.Unmarshal(raw, &plans); err != nil || len(plans) != 1 {
		t.Fatal("decode native retirement point plan", err)
	}
	return plans[0].Plan, raw, elapsed, types, statement.ParamOIDs
}

func assertHistoricalPhoneRetirementPointAccess(t *testing.T, root phonePreparationRootPlanNode) {
	t.Helper()
	var visit func(phonePreparationRootPlanNode)
	visit = func(n phonePreparationRootPlanNode) {
		key := ""
		switch n.Relation {
		case "request_key_mappings", "identity_command_id_claims", "commands":
			key = "command_id"
		case "users":
			key = "user_id"
		case "user_anonymize_cascades":
			key = "cascade_id"
			if strings.Contains(n.Condition, "command_key") {
				key = "command_key"
			}
		case "user_anonymize_consumers":
			key = "consumer_id"
		case "request_key_namespaces":
			key = "namespace"
		}
		if key != "" && n.Node != "ModifyTable" {
			maximumRows := 1.0
			pointCondition := strings.Contains(n.Condition, key)
			if n.Relation == "user_anonymize_cascades" && !pointCondition {
				// insertUserAnonymizePendingSQL is the sole native cascade
				// writer: it atomically leaves idle before inserting one cascade.
				// No native writer resets privacy_disposition to idle, so this
				// exact tenant/user prefix cannot grow beyond one native row.
				// Revisit the bound if that lifecycle contract gains a reset.
				pointCondition = historicalPhoneRetirementNativeCascadePrefix(n)
			}
			if n.Relation == "user_anonymize_consumers" && !pointCondition {
				// The existing native ordinal check plus unique scoped ordinal
				// key bounds a whole enrolled manifest to 28 rows. Its prefix
				// remains bounded if PostgreSQL prefers it over the exact PK.
				pointCondition = strings.Contains(n.Condition, "tenant_id") && strings.Contains(n.Condition, "cascade_id") && strings.Contains(n.Condition, "generation")
				maximumRows = 28
			}
			if n.Node != "Index Scan" && n.Node != "Index Only Scan" ||
				!pointCondition || n.Rows+n.Removed+n.Rechecked > maximumRows || n.Loops > 1 || n.Searches != nil && *n.Searches > 1 {
				t.Fatalf("native retirement joined outside one indexed key: relation=%s node=%s index=%s condition=%s rows=%v loops=%v", n.Relation, n.Node, n.Index, n.Condition, n.Rows+n.Removed+n.Rechecked, n.Loops)
			}
		}
		for _, child := range n.Plans {
			visit(child)
		}
	}
	visit(root)
	if root.SharedHits+root.SharedReads > 256 {
		t.Error("native retirement point statement exceeded 256 inclusive shared-buffer accesses")
	}
}

func historicalPhoneRetirementNativeCascadePrefix(n phonePreparationRootPlanNode) bool {
	if n.Index != "user_anonymize_cascades_tenant_id_user_id_privacy_epoch_key" {
		return false
	}
	condition := strings.NewReplacer("(", "", ")", "").Replace(n.Condition)
	tenantPoint := strings.Contains(condition, "tenant_id::text =") || strings.Contains(condition, "tenant_id =")
	userPoint := strings.Contains(condition, "user_id::text =") || strings.Contains(condition, "user_id =")
	return tenantPoint && userPoint && !strings.Contains(condition, " OR ")
}

func TestHistoricalPhoneRetirementNativeCascadePrefix(t *testing.T) {
	base := phonePreparationRootPlanNode{Index: "user_anonymize_cascades_tenant_id_user_id_privacy_epoch_key",
		Condition: "(((a.tenant_id)::text = (r.tenant_id)::text) AND ((a.user_id)::text = (u.user_id)::text))"}
	if !historicalPhoneRetirementNativeCascadePrefix(base) {
		t.Fatal("exact native one-cascade-per-account prefix was rejected")
	}
	for _, bad := range []phonePreparationRootPlanNode{
		{Index: base.Index, Condition: "a.tenant_id = r.tenant_id"},
		{Index: base.Index, Condition: "a.user_id = u.user_id"},
		{Index: base.Index, Condition: "a.tenant_id = r.tenant_id OR a.user_id = u.user_id"},
		{Index: base.Index, Condition: "a.tenant_id = r.tenant_id AND a.user_id >= u.user_id"},
		{Index: "other_index", Condition: base.Condition},
	} {
		if historicalPhoneRetirementNativeCascadePrefix(bad) {
			t.Fatal("non-point or unrelated cascade index was accepted")
		}
	}
}

func populateHistoricalPhoneRetirementQueryNeighbors(t *testing.T, f historicalPhoneRetirementNativeFixture, percentage int32) {
	t.Helper()
	setup, stop := context.WithTimeout(t.Context(), 90*time.Second)
	defer stop()
	manifest, err := freezeUserAnonymizeConsumers(testUserAnonymizeContracts())
	if err != nil {
		t.Fatal(err)
	}
	tx, err := f.pool.Raw().Begin(setup)
	if err != nil {
		t.Fatal("begin bounded native corpus setup", err)
	}
	defer func() { _ = rollbackPreparation(tx) }()
	if _, err := tx.Exec(setup, `SET LOCAL statement_timeout='45s'; SET LOCAL lock_timeout='2s'`); err != nil {
		t.Fatal("bound native corpus setup statements", err)
	}
	tenantArgs := []any{string(f.scope.TenantID), percentage}
	steps := []struct {
		name string
		sql  string
		args []any
	}{
		{"namespaces", `INSERT INTO identity.request_key_namespaces(namespace,key_identity)
 SELECT 'retirement-query-namespace-'||n::text,decode(repeat('03',32),'hex') FROM generate_series(1,6000) n`, nil},
		{"users", `INSERT INTO identity.users(tenant_id,user_id,status,version,authority_version,privacy_epoch,privacy_disposition)
 SELECT CASE WHEN mod(n,100)<$2 THEN $1 ELSE 'retirement-query-other' END,'query-user-'||n::text,'suspended',2,2,2,'anonymization-pending'
 FROM generate_series(1,6000) n`, tenantArgs},
		{"user-statistics", `ANALYZE identity.users`, nil},
		{"claims-and-journals", `WITH roots AS (
 INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 SELECT decode('40'||lpad(to_hex(n),30,'0'),'hex'),CASE WHEN mod(n,100)<$2 THEN $1 ELSE 'retirement-query-other' END,
 'identity.user.anonymize',decode(repeat('03',32),'hex'),1,decode('a0','hex') FROM generate_series(1,6000) n
 RETURNING command_id,tenant_id,purpose)
INSERT INTO identity.commands(command_id,tenant_id,purpose,state,generation,attempt,lease_owner,lease_until,heartbeat_at,created_at,updated_at,
 result_version,terminal_class,result,terminal_at)
 SELECT command_id,tenant_id,purpose,'committed',1,1,command_id,now(),now(),now(),now(),1,'committed',decode('a0','hex'),now() FROM roots`, tenantArgs},
		{"claim-and-journal-statistics", `ANALYZE identity.identity_command_id_claims; ANALYZE identity.commands`, nil},
		{"cascades", `INSERT INTO identity.user_anonymize_cascades(tenant_id,cascade_id,generation,user_id,command_key,operation,manifest_version,manifest_fingerprint,
 before_user_version,user_version,before_authority_version,authority_version,before_privacy_epoch,privacy_epoch,legal_hold,legal_hold_version,
 retention_policy_version,trigger_event_id,trigger_event_type,trigger_schema_version,requested_at,deadline,state)
 SELECT CASE WHEN mod(n,100)<$2 THEN $1 ELSE 'retirement-query-other' END,lpad(n::text,21,'0')||'Q',1,'query-user-'||n::text,
 decode('40'||lpad(to_hex(n),30,'0'),'hex'),'identity.user.anonymize','identity-lifecycle-consumers-v1',decode(repeat('04',32),'hex'),
 1,2,1,2,1,2,false,1,7,'retirement-query-event-'||n::text,'identity.anonymization_requested.v1',1,now(),now()+interval '1 hour','pending'
 FROM generate_series(1,6000) n`, tenantArgs},
		{"cascade-statistics", `ANALYZE identity.user_anonymize_cascades`, nil},
		{"complete-consumer-manifests", `INSERT INTO identity.user_anonymize_consumers(tenant_id,cascade_id,generation,ordinal,consumer_id,contract_version,contract_fingerprint)
 SELECT c.tenant_id,c.cascade_id,c.generation,m.ordinality-1,m.entry->>'consumer_id',(m.entry->>'contract_version')::bigint,decode(m.entry->>'contract_fingerprint','hex')
 FROM identity.user_anonymize_cascades c CROSS JOIN jsonb_array_elements($1::text::jsonb) WITH ORDINALITY AS m(entry,ordinality)
 WHERE c.trigger_event_id LIKE 'retirement-query-event-%'`, []any{manifest}},
		{"unrelated-mappings", `INSERT INTO identity.request_key_mappings(namespace,tenant_id,actor_id,actor_kind,method,route_id,key_digest,command_id,fingerprint,fingerprint_key_version,safe_fields)
 SELECT 'phone-provenance',CASE WHEN mod(n,100)<$2 THEN $1 ELSE 'retirement-query-other' END,
 'native-query-neighbor','service-account','POST','identity.unrelated',decode('40'||lpad(to_hex(n),62,'0'),'hex'),
	decode('41'||lpad(to_hex(n),30,'0'),'hex'),decode(repeat('03',32),'hex'),1,decode('a0','hex') FROM generate_series(1,6000) n`, tenantArgs},
		{"remaining-statistics", `ANALYZE identity.user_anonymize_consumers; ANALYZE identity.request_key_mappings; ANALYZE identity.request_key_namespaces`, nil},
	}
	for _, step := range steps {
		started := time.Now()
		args := append([]any{pgx.QueryExecModeSimpleProtocol}, step.args...)
		tag, err := tx.Exec(setup, step.sql, args...)
		if err != nil {
			t.Fatalf("native corpus setup stage %s failed after %s: %v", step.name, time.Since(started), err)
		}
		t.Logf("native corpus setup stage=%s rows=%d client=%s; excluded from retirement measurements", step.name, tag.RowsAffected(), time.Since(started))
	}
	if err := tx.Commit(setup); err != nil {
		t.Fatal("commit native point-query corpus setup", err)
	}
}
