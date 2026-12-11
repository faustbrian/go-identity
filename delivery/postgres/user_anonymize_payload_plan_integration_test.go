//go:build integration

package postgres

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

func TestUserAnonymizeQueuedPayloadQueriesAtScale(t *testing.T) {
	ctx, pool := intentDatabase(t)
	if _, err := pool.Exec(ctx, attemptSchemaSQL+stateSchemaSQL); err != nil {
		t.Fatal("install authentic worker and status schemas", err)
	}
	conn, err := pool.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Release()
	seedQueuedPayloadPlanCorpus(t, ctx, conn.Conn())
	history, err := (UserAnonymizePayloadMigrationSource{Version: 30, IndexVersion: 31}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, migration := range history {
		if _, err := conn.Exec(ctx, migration.UpSQL()); err != nil {
			t.Fatal("install populated ownership access path", err)
		}
	}
	if _, err := conn.Exec(ctx, `ANALYZE identity.delivery_intents; ANALYZE identity.delivery_processing`); err != nil {
		t.Fatal(err)
	}
	var engine, columns, indexes string
	var total, dense, indexed int
	var tableBytes, indexBytes int64
	if err := conn.QueryRow(ctx, `SELECT version(),
 (SELECT string_agg(table_name||'.'||column_name||' '||COALESCE(domain_name,udt_name),E'\n' ORDER BY table_name,ordinal_position)
 FROM information_schema.columns WHERE table_schema='identity' AND table_name IN ('delivery_intents','delivery_processing')),
 (SELECT string_agg(indexdef,E'\n' ORDER BY indexname) FROM pg_indexes
 WHERE schemaname='identity' AND tablename IN ('delivery_intents','delivery_processing')),
 count(*),count(*) FILTER(WHERE tenant_id='tenant-dense'),
 count(*) FILTER(WHERE ciphertext IS NOT NULL AND identity.delivery_binding_user(binding_aad) IS NOT NULL),
 pg_total_relation_size('identity.delivery_intents'),pg_relation_size('identity.identity_delivery_payload_account')
 FROM identity.delivery_intents`).Scan(&engine, &columns, &indexes, &total, &dense, &indexed, &tableBytes, &indexBytes); err != nil || total != 10420 || dense != 10160 || indexed != 7060 {
		t.Fatal("queued payload corpus distribution changed", total, dense, indexed, err)
	}
	t.Logf("engine=%s; rows=%d dense-tenant=%d account-index-entries=%d; intent-total-bytes=%d account-index-bytes=%d (%.2f%% of intent heap/TOAST/all-index total); columns:\n%s\nindexes:\n%s", engine, total, dense, indexed, tableBytes, indexBytes, 100*float64(indexBytes)/float64(tableBytes), columns, indexes)
	t.Log("New queries have no predecessor. An invocation adds one catalog readiness check, one indexed account candidate read (limit+1), and two point updates per erased effect. Lifecycle admission and audit use existing queries outside this fixture. Normal unforced planner, analyzed synthetic ordinary rows, one reserved native connection, no concurrent writers. Canonical AAD and 384-byte synthetic ciphertext model row width, not authenticated payload processing; no provider is called. One warmup and three actual warm client samples include transfer/decoding but exclude encoding, transaction setup, EXPLAIN and rollback. Mutating samples start from committed rows and roll back. Production workload, build costs and complete cleaner latency remain unmeasured.")

	t.Run("index-readiness", func(t *testing.T) {
		description, bindings := queuedPayloadPlanBindings(t, ctx, conn.Conn(), queuedPayloadIndexReadySQL, nil)
		var samples []time.Duration
		for sample := range 4 {
			tx := beginQueuedPayloadPlanSample(t, ctx, conn.Conn())
			started := time.Now()
			var ready bool
			if err := tx.QueryRow(ctx, queuedPayloadIndexReadySQL).Scan(&ready); err != nil || !ready {
				t.Fatal("populated index readiness not established", err)
			}
			elapsed := time.Since(started)
			rollbackQueuedPayloadPlanSample(t, tx)
			if sample != 0 {
				samples = append(samples, elapsed)
			}
		}
		tx := beginQueuedPayloadPlanSample(t, ctx, conn.Conn())
		plan, wire := explainQueuedPayloadPlan(t, ctx, tx, queuedPayloadIndexReadySQL, description, bindings)
		rollbackQueuedPayloadPlanSample(t, tx)
		if plan.Plan.ActualRows != 1 || plan.Plan.SharedHitBlocks+plan.Plan.SharedReadBlocks > 16 {
			t.Fatalf("readiness exceeded bounded catalog work: %s", wire)
		}
		t.Logf("warm index-readiness client samples=%v; instrumented server=%gms; plan=%s", samples, plan.ExecutionTime, wire)
	})

	for _, target := range []struct {
		name, deployment, tenant, user string
		fetch, returned                int32
	}{
		{"dense-limit-plus-one", "test", "tenant-dense", "dense", 17, 17},
		{"dense-single-row-limit", "test", "tenant-dense", "dense", 1, 1},
		{"dense-exhausted", "test", "tenant-dense", "dense", 81, 80},
		{"sparse", "test", "tenant-sparse", "sparse", 4, 3},
		{"other-tenant-same-account", "test", "tenant-other", "dense", 17, 17},
		{"other-deployment-same-account", "other", "tenant-dense", "dense", 17, 17},
		{"absent-account", "test", "tenant-dense", "absent", 17, 0},
		{"absent-tenant", "test", "tenant-absent", "dense", 17, 0},
		{"anonymous-same-text", "test", "tenant-anonymous", "dense", 17, 0},
	} {
		t.Run(target.name, func(t *testing.T) {
			args := []any{target.deployment, target.tenant, target.user, target.fetch}
			description, bindings := queuedPayloadPlanBindings(t, ctx, conn.Conn(), queuedPayloadCandidatesSQL, args)
			var samples []time.Duration
			for sample := range 4 {
				tx := beginQueuedPayloadPlanSample(t, ctx, conn.Conn())
				started := time.Now()
				rows := pgx.RowsFromResultReader(conn.Conn().TypeMap(), tx.Conn().PgConn().ExecParams(ctx, queuedPayloadCandidatesSQL, bindings.ParamValues, description.ParamOIDs, bindings.ParamFormats, nil))
				count := 0
				for rows.Next() {
					var effect, key string
					var index int32
					var aad, ciphertext []byte
					if err := rows.Scan(&effect, &index, &aad, &key, &ciphertext); err != nil {
						rows.Close()
						t.Fatal("decode native queued projection", err)
					}
					count++
				}
				queryErr := rows.Err()
				rows.Close()
				elapsed := time.Since(started)
				rollbackQueuedPayloadPlanSample(t, tx)
				if queryErr != nil || count != int(target.returned) {
					t.Fatal("candidate cardinality invalidates access-path measurement", count, target.returned, queryErr)
				}
				if sample != 0 {
					samples = append(samples, elapsed)
				}
			}
			tx := beginQueuedPayloadPlanSample(t, ctx, conn.Conn())
			plan, wire := explainQueuedPayloadPlan(t, ctx, tx, queuedPayloadCandidatesSQL, description, bindings)
			rollbackQueuedPayloadPlanSample(t, tx)
			// A nonexistent tenant cannot pass native privacy admission, but
			// measure its empty SQL seek too. The planner can prove that
			// partition empty through the older scoped pending index.
			allowEmptyTenantPath := target.name == "absent-tenant"
			assertQueuedPayloadPlan(t, plan, wire, "identity_delivery_payload_account", float64(target.returned), float64(target.returned)+4, allowEmptyTenantPath)
			if plan.Plan.ActualRows != float64(target.returned) {
				t.Fatalf("candidate LIMIT returned unexpected rows: %s", wire)
			}
			t.Logf("synthetic args=%v; actual warm candidate client samples=%v; instrumented server=%gms; plan=%s", args, samples, plan.ExecutionTime, wire)
		})
	}

	t.Run("per-effect-mutations", func(t *testing.T) {
		var effect string
		if err := conn.QueryRow(ctx, `SELECT effect_id FROM identity.delivery_intents
 WHERE deployment='test' AND tenant_id='tenant-dense' AND subject_id='legacy-dense'
 AND state='retry-wait' ORDER BY effect_id LIMIT 1`).Scan(&effect); err != nil {
			t.Fatal("select one committed queued effect", err)
		}
		for _, target := range []struct{ name, effect string }{{"present", effect}, {"absent", strings.Repeat("f", 64)}} {
			t.Run(target.name, func(t *testing.T) {
				args := []any{"test", "tenant-dense", target.effect}
				payloadDescription, payloadBindings := queuedPayloadPlanBindings(t, ctx, conn.Conn(), eraseQueuedPayloadSQL, args)
				processingDescription, processingBindings := queuedPayloadPlanBindings(t, ctx, conn.Conn(), eraseQueuedProcessingSQL, args)
				want := int64(0)
				if target.name == "present" {
					want = 1
				}
				var samples []time.Duration
				for sample := range 4 {
					tx := beginQueuedPayloadPlanSample(t, ctx, conn.Conn())
					started := time.Now()
					for _, statement := range []struct {
						sql         string
						description *pgconn.StatementDescription
						bindings    *pgx.ExtendedQueryBuilder
					}{{eraseQueuedPayloadSQL, payloadDescription, payloadBindings}, {eraseQueuedProcessingSQL, processingDescription, processingBindings}} {
						result := tx.Conn().PgConn().ExecParams(ctx, statement.sql, statement.bindings.ParamValues, statement.description.ParamOIDs, statement.bindings.ParamFormats, nil).Read()
						if result.Err != nil || result.CommandTag.RowsAffected() != want {
							t.Fatal("point mutation cardinality invalidates measurement", result.CommandTag, result.Err)
						}
					}
					elapsed := time.Since(started)
					rollbackQueuedPayloadPlanSample(t, tx)
					if sample != 0 {
						samples = append(samples, elapsed)
					}
				}
				for _, statement := range []struct {
					sql, index  string
					description *pgconn.StatementDescription
					bindings    *pgx.ExtendedQueryBuilder
				}{{eraseQueuedPayloadSQL, "delivery_intents_pkey", payloadDescription, payloadBindings}, {eraseQueuedProcessingSQL, "delivery_processing_pkey", processingDescription, processingBindings}} {
					tx := beginQueuedPayloadPlanSample(t, ctx, conn.Conn())
					plan, wire := explainQueuedPayloadPlan(t, ctx, tx, statement.sql, statement.description, statement.bindings)
					rollbackQueuedPayloadPlanSample(t, tx)
					assertQueuedPayloadPlan(t, plan, wire, statement.index, float64(want), 1, false)
					t.Logf("instrumented point mutation server=%gms; plan=%s", plan.ExecutionTime, wire)
				}
				t.Logf("synthetic args=%v; actual warm two-point-update client samples=%v", args, samples)
			})
		}
	})
}

func seedQueuedPayloadPlanCorpus(t *testing.T, ctx context.Context, conn *pgx.Conn) {
	t.Helper()
	if _, err := conn.Exec(ctx, `CREATE TEMP TABLE queued_payload_plan_rows(
 deployment text,tenant_id text,command_id bytea,effect_id text,subject_id text,binding_aad bytea,state text)`); err != nil {
		t.Fatal(err)
	}
	var rows [][]any
	for _, cohort := range []struct {
		deployment, tenant string
		count              int
	}{{"test", "tenant-dense", 10000}, {"other", "tenant-dense", 160}, {"test", "tenant-other", 160}, {"test", "tenant-sparse", 20}, {"test", "tenant-anonymous", 80}} {
		for n := range cohort.count {
			key := sha256.Sum256([]byte(fmt.Sprintf("%s:%s:%d", cohort.deployment, cohort.tenant, n)))
			user := fmt.Sprintf("account-%05d", n)
			if n < 160 {
				user = "dense"
			}
			state := []string{"planned", "retry-wait", "submitted", "outcome-unknown", "confirmed", "cancelled"}[n%6]
			if n < 160 {
				state = []string{"planned", "retry-wait", "submitted", "outcome-unknown"}[n%4]
			}
			if cohort.tenant == "tenant-sparse" {
				user = fmt.Sprintf("sparse-neighbor-%d", n)
				if n < 3 {
					user, state = "sparse", "planned"
				}
			}
			command := identity.CommandBinding{CommandID: identity.CommandID(base64.RawURLEncoding.EncodeToString(key[:16])), TenantID: identity.TenantID(cohort.tenant), UserID: identity.UserID(user), ActorID: "actor-plan", ActorKind: authorization.SubjectUser, OperationID: "identity.user.create", PolicyID: "policy-plan", PolicyVersion: 1, SchemaID: "schema-plan", SchemaVersion: 1, CorrelationID: "correlation-plan"}
			subject := "legacy-" + user
			if cohort.tenant == "tenant-anonymous" {
				command.UserID, command.AnonymousFlowID, subject = "", "dense", "dense"
			}
			effect := deliveryEffectID(cohort.deployment, command, 0)
			digest := sha256.Sum256(key[:16])
			binding := payloadBinding{Deployment: cohort.deployment, Command: command, Intent: kernel.DeliveryIntentPlan{EffectID: effect, Purpose: "verification", SubjectID: subject, TemplateID: "verify", TemplateVersion: 1, ProviderConfigVersion: 1, IntentDigest: digest, ExpiresAt: time.Date(2099, 1, 1, 0, 0, 0, 0, time.UTC)}, Provider: "test-provider", PolicyVersion: 1, DigestKeyVersion: 1}
			aad, err := custodyContext(binding, true)
			if err != nil {
				t.Fatal("canonical synthetic ownership binding", err)
			}
			rows = append(rows, []any{cohort.deployment, cohort.tenant, key[:16:16], effect, subject, aad.AdditionalData(), state})
		}
	}
	if _, err := conn.CopyFrom(ctx, pgx.Identifier{"queued_payload_plan_rows"}, []string{"deployment", "tenant_id", "command_id", "effect_id", "subject_id", "binding_aad", "state"}, pgx.CopyFromRows(rows)); err != nil {
		t.Fatal("seed bounded ordinary row distribution", err)
	}
	if _, err := conn.Exec(ctx, `INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 SELECT command_id,tenant_id,'identity.user.create',sha256(command_id),1,decode('01','hex') FROM queued_payload_plan_rows;
 INSERT INTO identity.commands(command_id,tenant_id,purpose)
 SELECT command_id,tenant_id,'identity.user.create' FROM queued_payload_plan_rows;
 INSERT INTO identity.delivery_intents(deployment,tenant_id,effect_id,command_purpose,command_id,effect_index,
 purpose,subject_id,template_id,template_version,provider,provider_version,policy_version,intent_digest,digest_key_version,
 no_op,binding_aad,envelope_key_id,ciphertext,payload_erased_at,state,expires_at)
 SELECT deployment,tenant_id,effect_id,'identity.user.create',command_id,0,'verification',subject_id,'verify',1,
 'test-provider',1,1,sha256(command_id),1,false,binding_aad,
 CASE WHEN state IN ('confirmed','cancelled') THEN NULL ELSE 'envelope-plan' END,
 CASE WHEN state IN ('confirmed','cancelled') THEN NULL ELSE decode(repeat('01',384),'hex') END,
 CASE WHEN state IN ('confirmed','cancelled') THEN clock_timestamp() ELSE NULL END,state,'2099-01-01T00:00:00Z'
 FROM queued_payload_plan_rows;
 INSERT INTO identity.delivery_processing(deployment,tenant_id,effect_id,generation,attempt_number,policy_digest,next_attempt_at)
 SELECT deployment,tenant_id,effect_id,1,1,sha256(command_id),clock_timestamp()
 FROM queued_payload_plan_rows WHERE state='retry-wait';
 DROP TABLE queued_payload_plan_rows`); err != nil {
		t.Fatal("commit ordinary rows with real foreign keys, checks and triggers", err)
	}
}

func queuedPayloadPlanBindings(t *testing.T, ctx context.Context, conn *pgx.Conn, sql string, args []any) (*pgconn.StatementDescription, *pgx.ExtendedQueryBuilder) {
	t.Helper()
	description, err := conn.Prepare(ctx, "", sql)
	if err != nil {
		t.Fatal("describe exact application SQL", err)
	}
	bindings := new(pgx.ExtendedQueryBuilder)
	if err := bindings.Build(conn.TypeMap(), description, args); err != nil {
		t.Fatal("encode application pgx arguments", err)
	}
	// Build uses pgx's own extended-query encoding: strings prefer text;
	// int32 limits use the native int4 binary codec selected by the real OID.
	t.Logf("exact SQL=%s; synthetic args=%v; pgx parameter OIDs=%v formats=%v", sql, args, description.ParamOIDs, bindings.ParamFormats)
	return description, bindings
}

func beginQueuedPayloadPlanSample(t *testing.T, ctx context.Context, conn *pgx.Conn) pgx.Tx {
	t.Helper()
	tx, err := conn.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cleanup, done := context.WithTimeout(context.Background(), 3*time.Second)
		defer done()
		_ = tx.Rollback(cleanup)
	})
	if _, err := tx.Exec(ctx, `SET LOCAL statement_timeout='2s'; SET LOCAL lock_timeout='250ms'`); err != nil {
		t.Fatal(err)
	}
	return tx
}

func rollbackQueuedPayloadPlanSample(t *testing.T, tx pgx.Tx) {
	t.Helper()
	cleanup, done := context.WithTimeout(context.Background(), 3*time.Second)
	defer done()
	if err := tx.Rollback(cleanup); err != nil {
		t.Fatal("release plan sample locks", err)
	}
}

func explainQueuedPayloadPlan(t *testing.T, ctx context.Context, tx pgx.Tx, sql string, description *pgconn.StatementDescription, bindings *pgx.ExtendedQueryBuilder) (deliveryAccountAdmissionPlan, []byte) {
	t.Helper()
	rows := pgx.RowsFromResultReader(tx.Conn().TypeMap(), tx.Conn().PgConn().ExecParams(ctx, "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) "+sql, bindings.ParamValues, description.ParamOIDs, bindings.ParamFormats, nil))
	wire, err := pgx.CollectOneRow(rows, pgx.RowTo[[]byte])
	var plans []deliveryAccountAdmissionPlan
	if err != nil {
		t.Fatal("execute native populated query plan", err)
	}
	if err := json.Unmarshal(wire, &plans); err != nil || len(plans) != 1 {
		t.Fatal("decode populated query plan", err)
	}
	return plans[0], wire
}

func assertQueuedPayloadPlan(t *testing.T, plan deliveryAccountAdmissionPlan, wire []byte, index string, returned, maximumExamined float64, allowEmptyTenantPath bool) {
	t.Helper()
	found := false
	var visit func(deliveryAccountAdmissionPlanNode)
	visit = func(node deliveryAccountAdmissionPlanNode) {
		emptySort := allowEmptyTenantPath && node.ActualRows == 0 && len(node.Plans) == 1 && node.Plans[0].ActualRows == 0
		if strings.Contains(node.NodeType, "Seq Scan") || (node.NodeType == "Sort" && !emptySort) {
			t.Fatalf("queued cleanup scanned or sorted a retained partition: %s", wire)
		}
		if allowEmptyTenantPath && node.IndexName == "identity_delivery_pending" {
			if !strings.Contains(node.IndexCond, "deployment") || !strings.Contains(node.IndexCond, "tenant_id") ||
				node.ActualLoops != 1 || node.ActualRows+node.RowsRemovedByFilter+node.RowsRemovedByIndexRecheck != 0 ||
				plan.Plan.SharedHitBlocks+plan.Plan.SharedReadBlocks > 6 {
				t.Fatalf("absent tenant was not an empty scoped index seek: %s", wire)
			}
			found = true
		}
		if node.IndexName == index {
			found = true
			if !strings.Contains(node.IndexCond, "deployment") || !strings.Contains(node.IndexCond, "tenant_id") || node.ActualLoops != 1 || node.ActualRows != returned || node.ActualRows+node.RowsRemovedByFilter+node.RowsRemovedByIndexRecheck > maximumExamined {
				t.Fatalf("queued cleanup lost its bounded scoped index work: %s", wire)
			}
			key := "effect_id"
			if index == "identity_delivery_payload_account" {
				key = "delivery_binding_user"
			}
			if !strings.Contains(node.IndexCond, key) {
				t.Fatalf("queued cleanup lost account/point key qualification: %s", wire)
			}
		}
		for _, child := range node.Plans {
			visit(child)
		}
	}
	visit(plan.Plan)
	// Parent buffers include their children; count the root only. This generous
	// bound admits row locks and maintained indexes, not a 10k-row tenant walk.
	blocks := plan.Plan.SharedHitBlocks + plan.Plan.SharedReadBlocks
	if !found || blocks > 8*maximumExamined+64 {
		t.Fatalf("queued cleanup exceeded indexed account/point work (%g blocks): %s", blocks, wire)
	}
}
