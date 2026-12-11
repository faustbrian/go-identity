//go:build integration

package postgres

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/jackc/pgx/v5"
)

func TestUserAnonymizeQueuedSignupPayloadQueryAtScale(t *testing.T) {
	ctx, pool := intentDatabase(t)
	history, err := (kernel.PasswordRegistrationMigrationSource{Base: kernel.MigrationSource{}, Version: 10}).Load(ctx)
	if err != nil {
		t.Fatal("load native original signup registration history", err)
	}
	if _, err := pool.Exec(ctx, history[len(history)-1].UpSQL()+attemptSchemaSQL+stateSchemaSQL); err != nil {
		t.Fatal("install native registration, worker and status schemas", err)
	}
	conn, err := pool.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Release()
	want := seedQueuedSignupPayloadPlanCorpus(t, ctx, conn.Conn())
	if _, err := conn.Exec(ctx, `ANALYZE identity.registration_bindings;
 ANALYZE identity.commands; ANALYZE identity.delivery_intents; ANALYZE identity.delivery_processing`); err != nil {
		t.Fatal("analyze native signup ownership and effect relations", err)
	}
	var engine, columns, indexes string
	var registrations, dense, sparse, commands, effects, denseProfile, otherDeployment int
	if err := conn.QueryRow(ctx, `SELECT version(),
 (SELECT string_agg(table_name||'.'||column_name||' '||COALESCE(domain_name,udt_name),E'\n' ORDER BY table_name,ordinal_position)
 FROM information_schema.columns WHERE table_schema='identity'
 AND table_name IN ('registration_bindings','commands','delivery_intents')),
 (SELECT string_agg(indexdef,E'\n' ORDER BY tablename,indexname) FROM pg_indexes
 WHERE schemaname='identity' AND tablename IN ('registration_bindings','commands','delivery_intents')),
 (SELECT count(*) FROM identity.registration_bindings),
 (SELECT count(*) FROM identity.registration_bindings WHERE tenant_id='signup-dense'),
 (SELECT count(*) FROM identity.registration_bindings WHERE tenant_id='signup-sparse'),
 (SELECT count(*) FROM identity.commands),
 (SELECT count(*) FROM identity.delivery_intents),
 (SELECT count(*) FROM identity.delivery_intents WHERE deployment='test' AND tenant_id='signup-dense'
 AND command_purpose='identity.user.create' AND subject_id='user-9000'),
 (SELECT count(*) FROM identity.delivery_intents WHERE deployment='other')`).Scan(
		&engine, &columns, &indexes, &registrations, &dense, &sparse, &commands, &effects, &denseProfile, &otherDeployment); err != nil ||
		registrations != 10100 || dense != 10000 || sparse != 100 || commands != 12100 || effects != 12099 || denseProfile != 2000 || otherDeployment != 1 {
		t.Fatal("signup corpus distribution changed", registrations, dense, sparse, commands, effects, denseProfile, otherDeployment, err)
	}
	t.Logf("engine=%s; registrations=%d dense-tenant=%d sparse-tenant=%d commands=%d effects=%d dense-owner-unrelated-profile-effects=%d; columns:\n%s\nindexes:\n%s",
		engine, registrations, dense, sparse, commands, effects, denseProfile, columns, indexes)
	t.Log("New query, no predecessor: one incremental original-registration/command/effect lookup returns at most one signup payload per account invocation; unchanged profile and per-effect mutation SQL are not remeasured. Native pgx string bindings, analyzed ordinary synthetic rows, unforced planner, one reserved connection and no concurrent writers. Anonymous signup AAD is canonical; 384-byte ciphertext and terminal command receipts model storage only, not genuine cryptographic output or public signup. One discarded warmup and three warm client samples include transfer/decoding/validation but exclude encoding, transaction setup, EXPLAIN and rollback. Every locking sample rolls back. Complete cleaner/admission latency, cold caches, contention, commit cost and production throughput remain unmeasured.")

	for _, target := range []struct{ name, deployment, tenant, account string }{
		{"dense-planned", "test", "signup-dense", "user-9000"},
		{"dense-retry-wait", "test", "signup-dense", "user-9001"},
		{"sparse-planned", "test", "signup-sparse", "user-96"},
		{"sparse-retry-wait", "test", "signup-sparse", "user-97"},
		{"reused-account-dense", "test", "signup-dense", "user-12"},
		{"reused-account-sparse", "test", "signup-sparse", "user-12"},
		{"other-deployment", "other", "signup-dense", "user-9000"},
		{"absent-deployment", "absent", "signup-dense", "user-9000"},
		{"absent-account", "test", "signup-dense", "absent"},
		{"absent-tenant", "test", "signup-absent", "user-12"},
		{"wrong-tenant", "test", "signup-sparse", "user-9000"},
		{"effect-absent", "test", "signup-dense", "user-6"},
		{"submitted-effect", "test", "signup-dense", "user-2"},
		{"uncertain-effect", "test", "signup-dense", "user-3"},
		{"confirmed-retired-custody", "test", "signup-dense", "user-4"},
		{"cancelled-retired-custody", "test", "signup-dense", "user-5"},
	} {
		t.Run(target.name, func(t *testing.T) {
			args := []any{target.deployment, target.tenant, target.account}
			description, bindings := queuedPayloadPlanBindings(t, ctx, conn.Conn(), queuedSignupPayloadCandidateSQL, args)
			expected, found := want[[3]string{target.deployment, target.tenant, target.account}]
			var samples []time.Duration
			for sample := range 4 {
				tx := beginQueuedPayloadPlanSample(t, ctx, conn.Conn())
				started := time.Now()
				rows := pgx.RowsFromResultReader(conn.Conn().TypeMap(), tx.Conn().PgConn().ExecParams(ctx,
					queuedSignupPayloadCandidateSQL, bindings.ParamValues, description.ParamOIDs, bindings.ParamFormats, nil))
				count := 0
				for rows.Next() {
					var effect, key string
					var command, aad, ciphertext []byte
					if err := rows.Scan(&effect, &command, &aad, &key, &ciphertext); err != nil {
						rows.Close()
						t.Fatal("decode native original signup payload projection", err)
					}
					if !found || count != 0 || effect != expected.effect || !bytes.Equal(command, expected.command) ||
						!bytes.Equal(aad, expected.aad) || key != "signup-plan-envelope" || !bytes.Equal(ciphertext, bytes.Repeat([]byte{1}, 384)) {
						rows.Close()
						t.Fatal("signup lookup crossed original owner, command, deployment or custody boundary")
					}
					count++
				}
				queryErr := rows.Err()
				rows.Close()
				elapsed := time.Since(started)
				rollbackQueuedPayloadPlanSample(t, tx)
				wantRows := 0
				if found {
					wantRows = 1
				}
				if queryErr != nil || count != wantRows {
					t.Fatal("signup lookup changed exact candidate cardinality", count, wantRows, queryErr)
				}
				if sample != 0 {
					samples = append(samples, elapsed)
				}
			}
			tx := beginQueuedPayloadPlanSample(t, ctx, conn.Conn())
			plan, wire := explainQueuedPayloadPlan(t, ctx, tx, queuedSignupPayloadCandidateSQL, description, bindings)
			rollbackQueuedPayloadPlanSample(t, tx)
			returned := 0.0
			if found {
				returned = 1
			}
			allowSmallDeploymentSeek := target.deployment == "absent" || target.deployment == "other"
			assertQueuedSignupPayloadPointPlan(t, plan, wire, returned, allowSmallDeploymentSeek)
			t.Logf("Go bindings=string,string,string; synthetic args=%v; warm signup-candidate client samples=%v; instrumented server=%gms; plan=%s",
				args, samples, plan.ExecutionTime, wire)
		})
	}
}

type queuedSignupPayloadPlanRow struct {
	effect       string
	command, aad []byte
}

func seedQueuedSignupPayloadPlanCorpus(t *testing.T, ctx context.Context, conn *pgx.Conn) map[[3]string]queuedSignupPayloadPlanRow {
	t.Helper()
	if _, err := conn.Exec(ctx, `CREATE TEMP TABLE signup_payload_plan_rows(
 deployment text,tenant_id text,user_id text,command_id bytea,command_purpose text,
 effect_id text,subject_id text,binding_aad bytea,state text,has_effect boolean)`); err != nil {
		t.Fatal(err)
	}
	want := make(map[[3]string]queuedSignupPayloadPlanRow)
	var rows [][]any
	add := func(deployment, tenant, user, purpose string, ordinal int, hasEffect bool) {
		key := sha256.Sum256([]byte(fmt.Sprintf("signup-plan:%s:%s:%s:%d", tenant, user, purpose, ordinal)))
		command := identity.CommandBinding{
			CommandID: identity.CommandID(base64.RawURLEncoding.EncodeToString(key[:16])), TenantID: identity.TenantID(tenant),
			ActorID: "signup-plan-actor", ActorKind: authorization.SubjectServiceAccount, OperationID: purpose,
			PolicyID: "signup-plan-policy", PolicyVersion: 1, SchemaID: "signup-plan-schema", SchemaVersion: 1,
			CorrelationID: "signup-plan-correlation",
		}
		state := []string{"planned", "retry-wait", "submitted", "outcome-unknown", "confirmed", "cancelled"}[ordinal%6]
		subject := "signup-flow-" + user
		command.AnonymousFlowID = subject
		if purpose == "identity.user.create" {
			command.AnonymousFlowID, command.UserID, subject, state = "", identity.UserID(user), user, "planned"
		}
		effect := deliveryEffectID(deployment, command, 0)
		binding := payloadBinding{
			Deployment: deployment, Command: command,
			Intent: kernel.DeliveryIntentPlan{EffectID: effect, Purpose: "identity.email.verification-request", SubjectID: subject,
				TemplateID: "verify", TemplateVersion: 1, ProviderConfigVersion: 1,
				IntentDigest: sha256.Sum256(key[:16]), ExpiresAt: time.Date(2099, 1, 1, 0, 0, 0, 0, time.UTC)},
			Provider: "signup-plan-provider", PolicyVersion: 1, DigestKeyVersion: 1,
		}
		aad, err := custodyContext(binding, true)
		if err != nil {
			t.Fatal("encode canonical synthetic signup/profile custody", err)
		}
		rows = append(rows, []any{deployment, tenant, user, key[:16:16], purpose, effect, subject, aad.AdditionalData(), state, hasEffect})
		if purpose == "identity.password.signup" && hasEffect && (state == "planned" || state == "retry-wait") {
			want[[3]string{deployment, tenant, user}] = queuedSignupPayloadPlanRow{effect: effect, command: key[:16:16], aad: aad.AdditionalData()}
		}
	}
	for _, cohort := range []struct {
		tenant string
		count  int
	}{{"signup-dense", 10000}, {"signup-sparse", 100}} {
		for n := range cohort.count {
			add("test", cohort.tenant, fmt.Sprintf("user-%d", n), "identity.password.signup", n, n != 6)
		}
	}
	add("other", "signup-dense", "user-9000", "identity.password.signup", 9000, true)
	for n := range 2000 {
		add("test", "signup-dense", "user-9000", "identity.user.create", n, true)
	}
	if _, err := conn.CopyFrom(ctx, pgx.Identifier{"signup_payload_plan_rows"}, []string{
		"deployment", "tenant_id", "user_id", "command_id", "command_purpose", "effect_id", "subject_id", "binding_aad", "state", "has_effect",
	}, pgx.CopyFromRows(rows)); err != nil {
		t.Fatal("populate ordinary skewed signup/profile effect corpus", err)
	}
	if _, err := conn.Exec(ctx, `INSERT INTO identity.identity_command_id_claims
 (command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 SELECT DISTINCT command_id,tenant_id,command_purpose,sha256(command_id),1,decode('a0','hex') FROM signup_payload_plan_rows;
 INSERT INTO identity.commands
 (command_id,tenant_id,purpose,state,generation,attempt,lease_owner,lease_until,heartbeat_at,created_at,updated_at,
 result_version,terminal_class,result,terminal_at)
 SELECT DISTINCT command_id,tenant_id,command_purpose,'committed',1,1,command_id,statement_timestamp(),statement_timestamp(),
 statement_timestamp(),statement_timestamp(),1,'committed',decode('a0','hex'),statement_timestamp()
 FROM signup_payload_plan_rows;
 INSERT INTO identity.registration_bindings(tenant_id,purpose,command_id,user_id,identifier_id,credential_id)
 SELECT DISTINCT tenant_id,command_purpose,command_id,user_id,'identifier-'||user_id,'credential-'||user_id
 FROM signup_payload_plan_rows WHERE command_purpose='identity.password.signup';
 INSERT INTO identity.delivery_intents
 (deployment,tenant_id,effect_id,command_purpose,command_id,effect_index,purpose,subject_id,template_id,
 template_version,provider,provider_version,policy_version,intent_digest,digest_key_version,no_op,
 binding_aad,envelope_key_id,ciphertext,payload_erased_at,state,expires_at)
 SELECT deployment,tenant_id,effect_id,command_purpose,command_id,0,'identity.email.verification-request',subject_id,'verify',1,
 'signup-plan-provider',1,1,sha256(command_id),1,false,binding_aad,
 CASE WHEN state IN ('confirmed','cancelled') THEN NULL ELSE 'signup-plan-envelope' END,
 CASE WHEN state IN ('confirmed','cancelled') THEN NULL ELSE decode(repeat('01',384),'hex') END,
 CASE WHEN state IN ('confirmed','cancelled') THEN statement_timestamp() ELSE NULL END,state,'2099-01-01T00:00:00Z'
 FROM signup_payload_plan_rows WHERE has_effect;
 INSERT INTO identity.delivery_processing(deployment,tenant_id,effect_id,generation,attempt_number,policy_digest,next_attempt_at)
 SELECT deployment,tenant_id,effect_id,1,1,sha256(command_id),statement_timestamp()
 FROM signup_payload_plan_rows WHERE has_effect AND state='retry-wait';
 DROP TABLE signup_payload_plan_rows`); err != nil {
		t.Fatal("commit native original registration, command and delivery rows", err)
	}
	return want
}

func assertQueuedSignupPayloadPointPlan(t *testing.T, plan deliveryAccountAdmissionPlan, wire []byte, returned float64, allowSmallDeploymentSeek bool) {
	t.Helper()
	registration, command, effect, lockedEffect := false, false, false, false
	var visit func(deliveryAccountAdmissionPlanNode, bool)
	visit = func(node deliveryAccountAdmissionPlanNode, underLock bool) {
		examined := (node.ActualRows + node.RowsRemovedByFilter + node.RowsRemovedByIndexRecheck) * node.ActualLoops
		if node.NodeType == "LockRows" {
			if node.ActualRows != returned || node.ActualLoops > 1 || returned == 1 && node.ActualLoops != 1 {
				t.Fatalf("signup candidate lost its single delivery-row lock: %s", wire)
			}
			underLock = true
		}
		wrapper := node.NodeType == "CTE Scan" || node.NodeType == "Subquery Scan"
		if wrapper {
			if node.ActualRows > 1 || node.ActualLoops > 1 || examined > 1 {
				t.Fatalf("signup candidate repeated or expanded its unique owner/effect wrapper: %s", wire)
			}
		} else if strings.Contains(node.NodeType, "Scan") {
			if node.IndexName == "" || node.ActualLoops > 1 || examined > 1 {
				t.Fatalf("signup candidate examined more than one exact key per relation: %s", wire)
			}
			condition := node.IndexCond
			if strings.HasPrefix(node.IndexName, "registration_bindings_") {
				registration = strings.Contains(condition, "tenant_id") && strings.Contains(condition, "user_id")
			}
			if strings.HasPrefix(node.IndexName, "commands_") {
				command = strings.Contains(condition, "tenant_id") && strings.Contains(condition, "purpose") && strings.Contains(condition, "command_id")
			}
			if strings.HasPrefix(node.IndexName, "delivery_intents_") || strings.HasPrefix(node.IndexName, "identity_delivery_") {
				effect = strings.Contains(condition, "deployment") && strings.Contains(condition, "tenant_id") &&
					strings.Contains(condition, "command_id") && strings.Contains(condition, "effect_index")
				// The explicit empty and one-row deployments can use a
				// cheaper pending-index seek. Dense and ordinary workloads
				// still must use the exact command effect key.
				smallDeployment := allowSmallDeploymentSeek && node.IndexName == "identity_delivery_pending" &&
					node.ActualLoops == 1 && examined == returned && node.ActualRows == returned &&
					strings.Contains(condition, "deployment") && strings.Contains(condition, "tenant_id") &&
					node.SharedHitBlocks+node.SharedReadBlocks <= 3
				effect = effect || smallDeployment
				lockedEffect = effect && underLock
			}
		}
		for _, child := range node.Plans {
			visit(child, underLock)
		}
	}
	visit(plan.Plan, false)
	// Root buffers include child work; this allows three unique index/heap
	// lookups plus the delivery lock, not the dense owner's 2,000 other effects.
	blocks := plan.Plan.SharedHitBlocks + plan.Plan.SharedReadBlocks
	if plan.Plan.ActualRows != returned || plan.Plan.ActualLoops != 1 ||
		!registration || !command || !effect || !lockedEffect || blocks > 48 {
		t.Fatalf("signup candidate lost its bounded original-account/command/effect access path (%g blocks): %s", blocks, wire)
	}
}
