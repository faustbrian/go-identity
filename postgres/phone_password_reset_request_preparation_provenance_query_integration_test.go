//go:build integration

package postgres

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
)

type phonePreparationInsertCapture struct {
	sql  string
	args []any
}

type phonePreparationCaptureTx struct {
	pgx.Tx
	capture *phonePreparationInsertCapture
}

func (t phonePreparationCaptureTx) Exec(ctx context.Context, query string, args ...any) (pgconn.CommandTag, error) {
	if strings.HasPrefix(query, "INSERT INTO identity.request_key_mappings(") && strings.Contains(query, "phone_reset_request_preparation_subject_id") {
		t.capture.sql = query
		t.capture.args = append([]any(nil), args...)
		for i, arg := range t.capture.args {
			if raw, ok := arg.([]byte); ok {
				t.capture.args[i] = bytes.Clone(raw)
			}
		}
	}
	return t.Tx.Exec(ctx, query, args...)
}

func TestPhonePasswordResetRequestPreparationProvenanceQueriesAtScale(t *testing.T) {
	ctx, pool := phonePreparationProvenanceDatabase(t)
	history, err := (PhonePasswordResetRequestPreparationProvenanceMigrationSource{Version: 16, ValidationVersion: 17}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	installPhonePreparationProvenanceHistory(t, ctx, pool, history)
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version)
 SELECT CASE WHEN n%100=0 THEN 'sparse-root' ELSE 'dense-root' END,'root-'||n::text,'active',1
 FROM generate_series(1,12000) n`); err != nil {
		t.Fatal("populate representative native primary-key roots", err)
	}
	owner := &phoneRequestPreparationParticipant{prepare: func(context.Context, RequestKeyPreparationBinding, identity.RequestIntent) ([]byte, identity.UserID, error) {
		return []byte{1, 2, 3}, "recipient-a", nil
	}}
	c := phonePreparationCoordinator(t, pool, true, owner)
	capture := &phonePreparationInsertCapture{}
	c.requestKeyBegin = func(ctx context.Context) (pgx.Tx, error) {
		tx, err := pool.Raw().Begin(ctx)
		return phonePreparationCaptureTx{Tx: tx, capture: capture}, err
	}
	scope := RequestKeyScope{TenantID: "phone-tenant", ActorID: "native-service", ActorKind: authorization.SubjectServiceAccount, Method: "POST", RouteID: phoneResetRequestOutputPurpose}
	intent, _ := identity.NewRequestIntent(nil)
	key, _ := identity.NewIdempotencyKey([]byte("capture-production-insert"))
	if _, _, err := c.ResolvePreparedRequestKey(ctx, scope, key, intent, requestKeyCaller(scope), phoneResetRequestInputRegistration, owner); err != nil || len(capture.args) != 14 || capture.sql == "" {
		t.Fatal("capture actual selected native statement and driver bindings", err)
	}
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.request_key_mappings
 (namespace,tenant_id,actor_id,actor_kind,method,route_id,key_digest,command_id,fingerprint,fingerprint_key_version,safe_fields)
 SELECT 'phone-provenance',CASE WHEN n%100=0 THEN 'sparse-root' ELSE 'dense-root' END,'background-service',
 'service-account','POST','identity.unrelated',decode(lpad(to_hex(n),64,'0'),'hex'),decode(lpad(to_hex(n),32,'0'),'hex'),
 decode(repeat('03',32),'hex'),1,decode('a0','hex') FROM generate_series(1,6000) n;
 ANALYZE identity.users; ANALYZE identity.request_key_mappings; ANALYZE identity.identity_command_id_claims`); err != nil {
		t.Fatal("populate skewed neighboring mappings", err)
	}
	var engine, indexes string
	if err := pool.Raw().QueryRow(ctx, `SELECT version(),string_agg(indexdef,'; ' ORDER BY tablename,indexname)
 FROM pg_indexes WHERE schemaname='identity' AND tablename IN ('users','request_key_mappings','identity_command_id_claims')`).Scan(&engine, &indexes); err != nil {
		t.Fatal(err)
	}
	t.Logf("engine=%s indexes=%s; roots=12003 mappings=6001; 11880 dense and 120 sparse generated roots, 5940 dense and 60 sparse neighboring mappings; no new index", engine, indexes)
	t.Log("Exact production insert captured at driver boundary, including added string subject binding. New incremental cost: indexed root share lock inside BEFORE INSERT. One discarded warmup and three warm rollback-isolated EXPLAIN samples per case; excludes setup, pool acquisition, cold cache, commit/durability and production load. Contention order and rollback are separate deterministic tests, not inferred from latency.")
	for _, mode := range []string{"force_custom_plan", "force_generic_plan"} {
		for _, tc := range []struct {
			tenant, subject string
			matched         bool
		}{{"phone-tenant", "recipient-a", true}, {"dense-root", "root-1", true}, {"sparse-root", "root-100", true}, {"missing-tenant", "recipient-a", false}} {
			t.Run(mode+"/"+tc.tenant, func(t *testing.T) {
				for sample := range 4 {
					func() {
						tx, err := pool.Raw().Begin(ctx)
						if err != nil {
							t.Fatal(err)
						}
						defer func() { _ = tx.Rollback(ctx) }()
						if _, err := tx.Exec(ctx, "SET LOCAL plan_cache_mode="+mode+`; SET LOCAL lock_timeout='1s'; SET LOCAL statement_timeout='2s'`); err != nil {
							t.Fatal(err)
						}
						args := append([]any(nil), capture.args...)
						args[1], args[13] = tc.tenant, tc.subject
						args[6], args[7] = bytes.Repeat([]byte{0xf0}, 32), bytes.Repeat([]byte{0xf0}, 16)
						statement, err := tx.Conn().Prepare(ctx, "", capture.sql)
						if err != nil || len(statement.ParamOIDs) != len(args) {
							t.Fatal("prepare exact production insert", err)
						}
						codecs := pgtype.NewMap()
						types := make([]string, len(args))
						for i, arg := range args {
							types[i] = fmt.Sprintf("%T", arg)
							if _, err := codecs.Encode(statement.ParamOIDs[i], pgtype.BinaryFormatCode, arg, nil); err != nil {
								t.Fatal("encode actual driver binding", i, err)
							}
						}
						var raw []byte
						started := time.Now()
						if err := tx.QueryRow(ctx, "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) "+capture.sql, args...).Scan(&raw); err != nil {
							if tc.matched {
								t.Fatal("measure exact provenance insert and its trigger", err)
							}
							if state, ok := errors.AsType[*pgconn.PgError](err); !ok || state.Code != "23514" || state.ConstraintName != "identity_phone_reset_request_preparation_subject_admission" {
								t.Fatal("missing-root measurement did not reject at root admission", err)
							}
							if sample != 0 {
								t.Logf("sample=%d missing-root owning insert rejected client=%s; rejected statement has no EXPLAIN output", sample, time.Since(started))
							}
							return
						}
						elapsed := time.Since(started)
						var plan []struct {
							Plan struct {
								Inserted float64 `json:"Tuples Inserted"`
							}
						}
						if err := json.Unmarshal(raw, &plan); err != nil || len(plan) != 1 || plan[0].Plan.Inserted != 1 {
							t.Fatal("measured statement did not execute one fresh mapping insert", err)
						}
						if sample != 0 {
							t.Logf("sample=%d SQL=%s typed_bindings=%v native_OIDs=%v client_explain=%s plan_and_trigger_times=%s", sample, capture.sql, types, statement.ParamOIDs, elapsed, raw)
						}
					}()
					// The trigger's source predicate is the native root primary-key
					// point lookup. Inspect its parameterized access path as well as
					// the measured owning INSERT above; no planner settings disable scans.
					func() {
						tx, err := pool.Raw().Begin(ctx)
						if err != nil {
							t.Fatal(err)
						}
						defer func() { _ = tx.Rollback(ctx) }()
						var rootPlan []byte
						if err := tx.QueryRow(ctx, `EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON)
 SELECT 1 FROM identity.users u WHERE u.tenant_id=$1 AND u.user_id=$2
 AND u.status='active' AND u.privacy_disposition='idle' FOR SHARE OF u`, tc.tenant, tc.subject).Scan(&rootPlan); err != nil {
							t.Fatal(err)
						}
						var plans []struct{ Plan phonePreparationRootPlanNode }
						if err := json.Unmarshal(rootPlan, &plans); err != nil || len(plans) != 1 || !boundedPhonePreparationRootPlan(plans[0].Plan, tc.matched) {
							t.Fatal("root fence did not retain a single bounded indexed tenant/subject lookup", string(rootPlan), err)
						}
						if sample == 1 {
							t.Logf("root predicate access path=%s", rootPlan)
						}
					}()
				}
			})
		}
	}
}

type phonePreparationRootPlanNode struct {
	Node        string                         `json:"Node Type"`
	Relation    string                         `json:"Relation Name"`
	Index       string                         `json:"Index Name"`
	Condition   string                         `json:"Index Cond"`
	Rows        float64                        `json:"Actual Rows"`
	Loops       float64                        `json:"Actual Loops"`
	Removed     float64                        `json:"Rows Removed by Filter"`
	Rechecked   float64                        `json:"Rows Removed by Index Recheck"`
	Searches    *float64                       `json:"Index Searches"`
	SharedHits  float64                        `json:"Shared Hit Blocks"`
	SharedReads float64                        `json:"Shared Read Blocks"`
	Plans       []phonePreparationRootPlanNode `json:"Plans"`
}

func boundedPhonePreparationRootPlan(root phonePreparationRootPlanNode, matched bool) bool {
	want := 0.0
	if matched {
		want = 1
	}
	// This fixed 12003-root corpus must perform one LockRows/index operation,
	// not hide broad traversal behind a one-row result. Eight inclusive shared
	// blocks allow either installed index's shallow descent and locked heap row.
	if root.Node != "LockRows" || root.Rows != want || root.Loops != 1 || len(root.Plans) != 1 ||
		root.SharedHits+root.SharedReads > 8 {
		return false
	}
	lookup := root.Plans[0]
	if lookup.Node != "Index Scan" || lookup.Relation != "users" || len(lookup.Plans) != 0 ||
		(lookup.Index != "users_pkey" && lookup.Index != "identity_users_status_order") ||
		lookup.Rows != want || lookup.Loops != 1 || lookup.Removed != 0 || lookup.Rechecked != 0 ||
		lookup.SharedHits+lookup.SharedReads > 8 || lookup.Searches != nil && *lookup.Searches != 1 {
		return false
	}
	condition := strings.NewReplacer("(", "", ")", "").Replace(lookup.Condition)
	condition = strings.Join(strings.Fields(condition), " ")
	tenantPoint := strings.Contains(condition, "tenant_id::text =") || strings.Contains(condition, "tenant_id =")
	subjectPoint := strings.Contains(condition, "user_id::text =") || strings.Contains(condition, "user_id =")
	return tenantPoint && subjectPoint && !strings.Contains(condition, " OR ")
}

func TestPhonePreparationRootPointPlanBounds(t *testing.T) {
	for _, index := range []string{"users_pkey", "identity_users_status_order"} {
		root := phonePreparationRootPlanNode{Node: "LockRows", Rows: 1, Loops: 1, SharedHits: 3,
			Plans: []phonePreparationRootPlanNode{{Node: "Index Scan", Relation: "users", Index: index, Rows: 1, Loops: 1,
				Condition: "(((tenant_id)::text = 'dense-root'::text) AND (status = 'active'::text) AND ((user_id)::text = 'root-1'::text))",
				Searches:  new(float64(1)), SharedHits: 3}}}
		if !boundedPhonePreparationRootPlan(root, true) {
			t.Fatal("actual single-point native index path was rejected", index)
		}
		for _, mutate := range []func(*phonePreparationRootPlanNode){
			func(r *phonePreparationRootPlanNode) { r.Plans[0].Node = "Seq Scan" },
			func(r *phonePreparationRootPlanNode) { r.Plans[0].Condition = "tenant_id = 'dense-root'" },
			func(r *phonePreparationRootPlanNode) { r.Plans[0].Removed = 12000 },
			func(r *phonePreparationRootPlanNode) { r.Plans[0].Searches = new(float64(2)) },
			func(r *phonePreparationRootPlanNode) { r.Plans[0].Loops = 2 },
			func(r *phonePreparationRootPlanNode) { r.SharedHits = 12000 },
		} {
			candidate := root
			candidate.Plans = append([]phonePreparationRootPlanNode(nil), root.Plans...)
			mutate(&candidate)
			if boundedPhonePreparationRootPlan(candidate, true) {
				t.Fatal("broad or repeated root traversal was accepted", candidate)
			}
		}
		root.Rows, root.Plans[0].Rows = 0, 0
		if !boundedPhonePreparationRootPlan(root, false) || boundedPhonePreparationRootPlan(root, true) {
			t.Fatal("root existence was not checked separately from the point access path")
		}
	}
}
