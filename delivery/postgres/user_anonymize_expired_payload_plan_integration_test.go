//go:build integration

package postgres

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/jackc/pgx/v5"
)

func TestUserAnonymizeExpiredPayloadQueriesAtScale(t *testing.T) {
	ctx, pool := intentDatabase(t)
	if _, err := pool.Exec(ctx, attemptSchemaSQL+stateSchemaSQL); err != nil {
		t.Fatal("install authentic worker and status schemas", err)
	}
	conn, err := pool.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Release()
	due := seedExpiredPayloadPlanCorpus(t, ctx, conn.Conn())
	ownership, err := (UserAnonymizePayloadMigrationSource{Version: 30, IndexVersion: 31}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	expiry, err := (UserAnonymizeExpiredPayloadMigrationSource{Version: 32}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, migration := range append(ownership, expiry...) {
		if _, err := conn.Exec(ctx, migration.UpSQL()); err != nil {
			t.Fatal("install populated account and expiry access paths", err)
		}
	}
	if _, err := conn.Exec(ctx, `ANALYZE identity.delivery_intents; ANALYZE identity.delivery_processing`); err != nil {
		t.Fatal(err)
	}
	var engine, columns, indexes string
	var total, busyLive, busyDue, otherDue, indexed int
	var tableBytes, indexBytes int64
	if err := conn.QueryRow(ctx, `SELECT version(),
 (SELECT string_agg(table_name||'.'||column_name||' '||COALESCE(domain_name,udt_name),E'\n' ORDER BY table_name,ordinal_position)
 FROM information_schema.columns WHERE table_schema='identity' AND table_name IN ('delivery_intents','delivery_processing')),
 (SELECT string_agg(indexdef,E'\n' ORDER BY indexname) FROM pg_indexes
 WHERE schemaname='identity' AND tablename IN ('delivery_intents','delivery_processing')),
 count(*),
 count(*) FILTER(WHERE deployment='test' AND tenant_id='tenant-dense' AND identity.delivery_binding_user(binding_aad)='busy' AND state IN ('submitted','outcome-unknown') AND expires_at>statement_timestamp()),
 count(*) FILTER(WHERE deployment='test' AND tenant_id='tenant-dense' AND identity.delivery_binding_user(binding_aad)='busy' AND state IN ('submitted','outcome-unknown') AND expires_at<=statement_timestamp()),
 count(*) FILTER(WHERE deployment='test' AND tenant_id='tenant-dense' AND identity.delivery_binding_user(binding_aad)='neighbor' AND expires_at<=statement_timestamp()),
 count(*) FILTER(WHERE ciphertext IS NOT NULL AND identity.delivery_binding_user(binding_aad) IS NOT NULL AND state IN ('submitted','outcome-unknown')),
 pg_total_relation_size('identity.delivery_intents'),pg_relation_size('identity.identity_delivery_expired_payload_account')
 FROM identity.delivery_intents`).Scan(&engine, &columns, &indexes, &total, &busyLive, &busyDue, &otherDue, &indexed, &tableBytes, &indexBytes); err != nil || total != 12065 || busyLive != 8000 || busyDue != 7 || otherDue != 2000 || indexed != 12033 {
		t.Fatal("expired corpus distribution changed", total, busyLive, busyDue, otherDue, indexed, err)
	}
	t.Logf("engine=%s; rows=%d busy-account-live=%d busy-account-due=%d same-tenant-other-owner-due=%d expiry-index-entries=%d; intent-total-bytes=%d incremental-expiry-index-bytes=%d (%.2f%% of intent heap/TOAST/all-index total); columns:\n%s\nindexes:\n%s", engine, total, busyLive, busyDue, otherDue, indexed, tableBytes, indexBytes, 100*float64(indexBytes)/float64(tableBytes), columns, indexes)
	t.Log("New query family, no predecessor: one readiness check and one due-account read (batch+1), followed by two point updates per erased effect; lifecycle admission/audit are outside this SQL fixture. Normal unforced planner, analyzed synthetic ordinary owned rows, one native connection, no concurrent writers. Canonical AAD and 384-byte ciphertext model ownership/row width, not authenticated payload processing. One discarded warmup and three warm client samples include transfer/decoding, exclude encoding, transaction setup, EXPLAIN and rollback. Every mutation and locking read rolls back. The extra partial index maintains retained uncertain payload inserts/expiry erasures; production frequency, WAL, build cost, contention, cold caches and complete cleaner latency are unmeasured.")

	t.Run("index-readiness", func(t *testing.T) {
		description, bindings := queuedPayloadPlanBindings(t, ctx, conn.Conn(), expiredPayloadIndexReadySQL, nil)
		var samples []time.Duration
		for sample := range 4 {
			tx := beginQueuedPayloadPlanSample(t, ctx, conn.Conn())
			started := time.Now()
			rows := pgx.RowsFromResultReader(conn.Conn().TypeMap(), tx.Conn().PgConn().ExecParams(ctx, expiredPayloadIndexReadySQL, bindings.ParamValues, description.ParamOIDs, bindings.ParamFormats, nil))
			ready, err := pgx.CollectOneRow(rows, pgx.RowTo[bool])
			elapsed := time.Since(started)
			rollbackQueuedPayloadPlanSample(t, tx)
			if err != nil || !ready {
				t.Fatal("populated expiry index is not ready", err)
			}
			if sample != 0 {
				samples = append(samples, elapsed)
			}
		}
		tx := beginQueuedPayloadPlanSample(t, ctx, conn.Conn())
		plan, wire := explainQueuedPayloadPlan(t, ctx, tx, expiredPayloadIndexReadySQL, description, bindings)
		rollbackQueuedPayloadPlanSample(t, tx)
		if plan.Plan.ActualRows != 1 || plan.Plan.SharedHitBlocks+plan.Plan.SharedReadBlocks > 16 {
			t.Fatalf("readiness exceeded bounded catalog work: %s", wire)
		}
		t.Logf("warm readiness client samples=%v; instrumented server=%gms; plan=%s", samples, plan.ExecutionTime, wire)
	})

	for _, target := range []struct {
		name, deployment, tenant, user string
		fetch                          int32
	}{
		{"busy-single", "test", "tenant-dense", "busy", 1},
		{"busy-batch-plus-one", "test", "tenant-dense", "busy", 3},
		{"busy-exhausted", "test", "tenant-dense", "busy", 17},
		{"many-live-none-due", "test", "tenant-dense", "no-due", 17},
		{"other-owner-batch-plus-one", "test", "tenant-dense", "neighbor", 17},
		{"other-tenant-same-account", "test", "tenant-other", "busy", 17},
		{"other-deployment-same-account", "other", "tenant-dense", "busy", 17},
		{"absent-account", "test", "tenant-dense", "absent", 17},
		{"anonymous-same-text", "test", "tenant-anonymous", "busy", 17},
	} {
		t.Run(target.name, func(t *testing.T) {
			args := []any{target.deployment, target.tenant, target.user, target.fetch}
			description, bindings := queuedPayloadPlanBindings(t, ctx, conn.Conn(), expiredPayloadCandidatesSQL, args)
			want := due[[3]string{target.deployment, target.tenant, target.user}]
			want = want[:min(len(want), int(target.fetch))]
			var samples []time.Duration
			for sample := range 4 {
				tx := beginQueuedPayloadPlanSample(t, ctx, conn.Conn())
				started := time.Now()
				rows := pgx.RowsFromResultReader(conn.Conn().TypeMap(), tx.Conn().PgConn().ExecParams(ctx, expiredPayloadCandidatesSQL, bindings.ParamValues, description.ParamOIDs, bindings.ParamFormats, nil))
				count := 0
				for rows.Next() {
					var effect, key string
					var index int32
					var aad, ciphertext []byte
					if err := rows.Scan(&effect, &index, &aad, &key, &ciphertext); err != nil || count >= len(want) || effect != want[count].effect || index != 0 || !bytes.Equal(aad, want[count].aad) || key != "envelope-plan" || !bytes.Equal(ciphertext, bytes.Repeat([]byte{1}, 384)) {
						rows.Close()
						t.Fatal("due candidate crossed exact owner/state/expiry/order/batch boundary", count, effect, err)
					}
					count++
				}
				queryErr := rows.Err()
				rows.Close()
				elapsed := time.Since(started)
				rollbackQueuedPayloadPlanSample(t, tx)
				if queryErr != nil || count != len(want) {
					t.Fatal("due candidate cardinality changed", count, len(want), queryErr)
				}
				if sample != 0 {
					samples = append(samples, elapsed)
				}
			}
			tx := beginQueuedPayloadPlanSample(t, ctx, conn.Conn())
			plan, wire := explainQueuedPayloadPlan(t, ctx, tx, expiredPayloadCandidatesSQL, description, bindings)
			rollbackQueuedPayloadPlanSample(t, tx)
			assertExpiredPayloadCandidatePlan(t, plan, wire, float64(len(want)))
			t.Logf("synthetic args=%v; warm due-candidate client samples=%v; instrumented server=%gms; plan=%s", args, samples, plan.ExecutionTime, wire)
		})
	}

	t.Run("per-effect-mutations", func(t *testing.T) {
		busy := due[[3]string{"test", "tenant-dense", "busy"}]
		submitted := busy[slices.IndexFunc(busy, func(row expiredPayloadPlanRow) bool { return row.state == "submitted" })].effect
		unknown := busy[slices.IndexFunc(busy, func(row expiredPayloadPlanRow) bool { return row.state == "outcome-unknown" })].effect
		for _, target := range []struct{ name, effect string }{
			{"submitted-due", submitted},
			{"unknown-due", unknown},
			{"absent", strings.Repeat("f", 64)},
		} {
			t.Run(target.name, func(t *testing.T) {
				args := []any{"test", "tenant-dense", target.effect}
				want := int64(1)
				if target.name == "absent" {
					want = 0
				}
				for _, statement := range []struct{ name, sql, index string }{
					{"erase", eraseExpiredPayloadSQL, "delivery_intents_pkey"},
					{"retry-clear", clearExpiredPayloadRetrySQL, "delivery_processing_pkey"},
				} {
					t.Run(statement.name, func(t *testing.T) {
						description, bindings := queuedPayloadPlanBindings(t, ctx, conn.Conn(), statement.sql, args)
						var samples []time.Duration
						for sample := range 4 {
							tx := beginQueuedPayloadPlanSample(t, ctx, conn.Conn())
							started := time.Now()
							result := tx.Conn().PgConn().ExecParams(ctx, statement.sql, bindings.ParamValues, description.ParamOIDs, bindings.ParamFormats, nil).Read()
							elapsed := time.Since(started)
							rollbackQueuedPayloadPlanSample(t, tx)
							if result.Err != nil || result.CommandTag.RowsAffected() != want {
								t.Fatal("point mutation cardinality changed", result.CommandTag, result.Err)
							}
							if statement.name == "erase" && want == 1 && (len(result.Rows) != 1 || string(result.Rows[0][0]) != target.effect) {
								t.Fatal("expiry erasure returned another effect")
							}
							if sample != 0 {
								samples = append(samples, elapsed)
							}
						}
						tx := beginQueuedPayloadPlanSample(t, ctx, conn.Conn())
						plan, wire := explainQueuedPayloadPlan(t, ctx, tx, statement.sql, description, bindings)
						rollbackQueuedPayloadPlanSample(t, tx)
						assertQueuedPayloadPlan(t, plan, wire, statement.index, float64(want), 1, false)
						t.Logf("synthetic args=%v; warm point-mutation client samples=%v; instrumented server=%gms; plan=%s", args, samples, plan.ExecutionTime, wire)
					})
				}
			})
		}
	})
}

type expiredPayloadPlanRow struct {
	effect  string
	state   string
	aad     []byte
	expires time.Time
}

func seedExpiredPayloadPlanCorpus(t *testing.T, ctx context.Context, conn *pgx.Conn) map[[3]string][]expiredPayloadPlanRow {
	t.Helper()
	if _, err := conn.Exec(ctx, `CREATE TEMP TABLE expired_payload_plan_rows(
 deployment text,tenant_id text,command_id bytea,effect_id text,subject_id text,binding_aad bytea,state text,expires_at timestamptz)`); err != nil {
		t.Fatal(err)
	}
	due := make(map[[3]string][]expiredPayloadPlanRow)
	var rows [][]any
	for _, cohort := range []struct {
		deployment, tenant, user string
		count, expired           int
		queued, anonymous        bool
	}{
		{"test", "tenant-dense", "busy", 8007, 7, false, false},
		{"test", "tenant-dense", "no-due", 2000, 0, false, false},
		{"test", "tenant-dense", "neighbor", 2000, 2000, false, false},
		{"test", "tenant-other", "busy", 13, 13, false, false},
		{"other", "tenant-dense", "busy", 13, 13, false, false},
		{"test", "tenant-anonymous", "busy", 20, 20, false, true},
		{"test", "tenant-dense", "busy", 12, 12, true, false},
	} {
		for n := range cohort.count {
			key := sha256.Sum256([]byte(fmt.Sprintf("expiry:%s:%s:%s:%t:%d", cohort.deployment, cohort.tenant, cohort.user, cohort.queued, n)))
			command := identity.CommandBinding{CommandID: identity.CommandID(base64.RawURLEncoding.EncodeToString(key[:16])), TenantID: identity.TenantID(cohort.tenant), UserID: identity.UserID(cohort.user), ActorID: "actor-plan", ActorKind: authorization.SubjectUser, OperationID: "identity.user.create", PolicyID: "policy-plan", PolicyVersion: 1, SchemaID: "schema-plan", SchemaVersion: 1, CorrelationID: "correlation-plan"}
			if cohort.anonymous {
				command.UserID, command.AnonymousFlowID = "", cohort.user
			}
			expires := time.Date(2099, 1, 1, 0, 0, n%3, 0, time.UTC)
			if n < cohort.expired {
				expires = time.Date(2000, 1, 1, 0, 0, n%3, 0, time.UTC)
			}
			state := []string{"submitted", "outcome-unknown"}[n%2]
			if cohort.queued {
				state = []string{"planned", "retry-wait"}[n%2]
			}
			effect := deliveryEffectID(cohort.deployment, command, 0)
			digest := sha256.Sum256(key[:16])
			subject := "legacy-" + cohort.user
			if cohort.anonymous {
				subject = command.AnonymousFlowID
			}
			binding := payloadBinding{Deployment: cohort.deployment, Command: command, Intent: kernel.DeliveryIntentPlan{EffectID: effect, Purpose: "verification", SubjectID: subject, TemplateID: "verify", TemplateVersion: 1, ProviderConfigVersion: 1, IntentDigest: digest, ExpiresAt: expires}, Provider: "test-provider", PolicyVersion: 1, DigestKeyVersion: 1}
			aad, err := custodyContext(binding, true)
			if err != nil {
				t.Fatal("canonical synthetic ownership binding", err)
			}
			rows = append(rows, []any{cohort.deployment, cohort.tenant, key[:16:16], effect, binding.Intent.SubjectID, aad.AdditionalData(), state, expires})
			if n < cohort.expired && !cohort.queued && !cohort.anonymous {
				scope := [3]string{cohort.deployment, cohort.tenant, cohort.user}
				due[scope] = append(due[scope], expiredPayloadPlanRow{effect: effect, state: state, aad: aad.AdditionalData(), expires: expires})
			}
		}
	}
	if _, err := conn.CopyFrom(ctx, pgx.Identifier{"expired_payload_plan_rows"}, []string{"deployment", "tenant_id", "command_id", "effect_id", "subject_id", "binding_aad", "state", "expires_at"}, pgx.CopyFromRows(rows)); err != nil {
		t.Fatal("seed bounded ordinary expiry distribution", err)
	}
	if _, err := conn.Exec(ctx, `INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 SELECT command_id,tenant_id,'identity.user.create',sha256(command_id),1,decode('01','hex') FROM expired_payload_plan_rows;
 INSERT INTO identity.commands(command_id,tenant_id,purpose)
 SELECT command_id,tenant_id,'identity.user.create' FROM expired_payload_plan_rows;
 INSERT INTO identity.delivery_intents(deployment,tenant_id,effect_id,command_purpose,command_id,effect_index,
 purpose,subject_id,template_id,template_version,provider,provider_version,policy_version,intent_digest,digest_key_version,
 no_op,binding_aad,envelope_key_id,ciphertext,state,expires_at)
 SELECT deployment,tenant_id,effect_id,'identity.user.create',command_id,0,'verification',subject_id,'verify',1,
 'test-provider',1,1,sha256(command_id),1,false,binding_aad,'envelope-plan',decode(repeat('01',384),'hex'),state,expires_at
 FROM expired_payload_plan_rows;
 INSERT INTO identity.delivery_processing(deployment,tenant_id,effect_id,generation,attempt_number,policy_digest,next_attempt_at)
 SELECT deployment,tenant_id,effect_id,1,1,sha256(command_id),clock_timestamp()
 FROM expired_payload_plan_rows;
 DROP TABLE expired_payload_plan_rows`); err != nil {
		t.Fatal("commit rows under authentic checks, foreign keys and triggers", err)
	}
	for scope := range due {
		slices.SortFunc(due[scope], func(a, b expiredPayloadPlanRow) int {
			if order := a.expires.Compare(b.expires); order != 0 {
				return order
			}
			return strings.Compare(a.effect, b.effect)
		})
	}
	return due
}

func assertExpiredPayloadCandidatePlan(t *testing.T, plan deliveryAccountAdmissionPlan, wire []byte, returned float64) {
	t.Helper()
	found := false
	var visit func(deliveryAccountAdmissionPlanNode)
	visit = func(node deliveryAccountAdmissionPlanNode) {
		if strings.Contains(node.NodeType, "Scan") && node.IndexName != "identity_delivery_expired_payload_account" || node.NodeType == "Sort" {
			t.Fatalf("expired cleanup scanned live owners or sorted retained rows: %s", wire)
		}
		if node.IndexName == "identity_delivery_expired_payload_account" {
			found = true
			if node.NodeType != "Index Scan" || node.ActualLoops != 1 || node.ActualRows != returned || node.RowsRemovedByFilter != 0 || node.RowsRemovedByIndexRecheck != 0 {
				t.Fatalf("expiry access path examined more than the due batch: %s", wire)
			}
			for _, key := range []string{"deployment", "tenant_id", "delivery_binding_user", "expires_at", "statement_timestamp()"} {
				if !strings.Contains(node.IndexCond, key) {
					t.Fatalf("expiry access path lost scoped account/deadline range %q: %s", key, wire)
				}
			}
		}
		for _, child := range node.Plans {
			visit(child)
		}
	}
	visit(plan.Plan)
	if !found || plan.Plan.ActualRows != returned || plan.Plan.SharedHitBlocks+plan.Plan.SharedReadBlocks > 8*returned+64 {
		t.Fatalf("expired cleanup lost bounded indexed due-account work: %s", wire)
	}
}
