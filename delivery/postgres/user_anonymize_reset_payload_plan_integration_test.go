//go:build integration

package postgres

import (
	"encoding/base64"
	"errors"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
)

func TestUserAnonymizeQueuedResetPayloadQueryAtScale(t *testing.T) {
	ctx, pool := intentDatabase(t)
	if _, err := pool.Exec(ctx, attemptSchemaSQL+stateSchemaSQL); err != nil {
		t.Fatal("install native delivery state", err)
	}
	conn, err := pool.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Release()
	seedQueuedPayloadPlanCorpus(t, ctx, conn.Conn())
	const tenant = "tenant-dense"
	targets := []struct {
		name, state, deployment string
		want                    bool
	}{
		{"planned", "planned", "test", true},
		{"retry-wait", "retry-wait", "test", true},
		{"submitted", "submitted", "test", false},
		{"retired", "cancelled", "test", false},
		{"another-deployment", "planned", "other", false},
		{"missing", "", "test", false},
	}
	commands := make([][]byte, len(targets))
	for i, target := range targets {
		command := make([]byte, 16)
		command[0], command[15] = 37, byte(i+1)
		commands[i] = command
		if target.state == "" {
			continue
		}
		original := identity.CommandBinding{TenantID: tenant, CommandID: identity.CommandID(base64.RawURLEncoding.EncodeToString(command))}
		effect := deliveryEffectID(target.deployment, original, 0)
		if _, err := conn.Exec(ctx, `WITH claim AS (
 INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 VALUES($1,'tenant-dense','identity.password.reset-request',sha256($1),1,decode('a0','hex')) RETURNING *
 ), original AS (
 INSERT INTO identity.commands (command_id,tenant_id,purpose,state,generation,attempt,lease_owner,lease_until,heartbeat_at,
 created_at,updated_at,result_version,terminal_class,result,terminal_at)
 SELECT command_id,tenant_id,purpose,'committed',1,1,command_id,statement_timestamp(),statement_timestamp(),statement_timestamp(),
 statement_timestamp(),1,'committed',decode('a0','hex'),statement_timestamp() FROM claim RETURNING *
 ) INSERT INTO identity.delivery_intents (deployment,tenant_id,effect_id,command_purpose,command_id,effect_index,
 purpose,subject_id,template_id,template_version,provider,provider_version,policy_version,intent_digest,digest_key_version,
 no_op,binding_aad,envelope_key_id,ciphertext,payload_erased_at,state,expires_at)
 SELECT $2,tenant_id,$3,purpose,command_id,0,purpose,'synthetic-flow','reset',1,'test-provider',1,1,sha256(command_id),1,
 false,decode('a0','hex'),CASE WHEN $4<>'cancelled' THEN 'envelope-plan' END,
 CASE WHEN $4<>'cancelled' THEN decode(repeat('01',384),'hex') END,
 CASE WHEN $4='cancelled' THEN clock_timestamp() END,$4,'2099-01-01T00:00:00Z' FROM original`, command, target.deployment, effect, target.state); err != nil {
			t.Fatal("populate exact retained reset effect and its command", err)
		}
	}
	if _, err := conn.Exec(ctx, `ANALYZE identity.commands; ANALYZE identity.delivery_intents`); err != nil {
		t.Fatal("analyze typed delivery and command relations", err)
	}
	for i, target := range targets {
		t.Run(target.name, func(t *testing.T) {
			command := commands[i]
			original := identity.CommandBinding{TenantID: tenant, CommandID: identity.CommandID(base64.RawURLEncoding.EncodeToString(command))}
			effect := deliveryEffectID("test", original, 0)
			args := []any{"test", tenant, command}
			description, bindings := queuedPayloadPlanBindings(t, ctx, conn.Conn(), queuedResetPayloadCandidateSQL, args)
			var samples []time.Duration
			for sample := range 4 {
				tx := beginQueuedPayloadPlanSample(t, ctx, conn.Conn())
				started := time.Now()
				var got string
				var aad, ciphertext []byte
				var key string
				err := tx.QueryRow(ctx, queuedResetPayloadCandidateSQL, args...).Scan(&got, &aad, &key, &ciphertext)
				elapsed := time.Since(started)
				rollbackQueuedPayloadPlanSample(t, tx)
				if (target.want && (err != nil || got != effect || len(aad) != 1 || aad[0] != 0xa0 || len(ciphertext) != 384)) ||
					(!target.want && !errors.Is(err, pgx.ErrNoRows)) {
					t.Fatal("typed original-command payload projection differs from retained state", err)
				}
				if sample != 0 {
					samples = append(samples, elapsed)
				}
			}
			tx := beginQueuedPayloadPlanSample(t, ctx, conn.Conn())
			plan, wire := explainQueuedPayloadPlan(t, ctx, tx, queuedResetPayloadCandidateSQL, description, bindings)
			rollbackQueuedPayloadPlanSample(t, tx)
			var returned float64
			if target.want {
				returned = 1
			}
			assertQueuedResetPointPlan(t, plan.Plan, wire, returned)
			t.Logf("warm client samples=%v; instrumented server=%gms; plan=%s", samples, plan.ExecutionTime, wire)
		})
	}
}

func assertQueuedResetPointPlan(t *testing.T, root deliveryAccountAdmissionPlanNode, wire []byte, returned float64) {
	t.Helper()
	var deliverySeek, commandSeek bool
	var visit func(deliveryAccountAdmissionPlanNode)
	visit = func(node deliveryAccountAdmissionPlanNode) {
		var keys []string
		switch node.IndexName {
		case "delivery_intents_deployment_tenant_id_command_id_effect_ind_key":
			deliverySeek = true
			keys = []string{"deployment", "tenant_id", "command_id", "effect_index"}
		case "commands_pkey":
			commandSeek = true
			keys = []string{"tenant_id", "purpose", "command_id"}
		}
		for _, key := range keys {
			if !strings.Contains(node.IndexCond, key) {
				t.Fatalf("reset point lookup lost %s qualification: %s", key, wire)
			}
		}
		if strings.Contains(node.NodeType, "Seq Scan") || node.ActualLoops > 1 ||
			len(keys) != 0 && node.ActualRows+node.RowsRemovedByFilter+node.RowsRemovedByIndexRecheck > 1 {
			t.Fatalf("reset point lookup examined more than one candidate: %s", wire)
		}
		for _, child := range node.Plans {
			visit(child)
		}
	}
	visit(root)
	if !deliverySeek || !commandSeek || root.ActualRows != returned || root.SharedReadBlocks+root.SharedHitBlocks > 24 {
		t.Fatalf("reset lookup is not two bounded native point seeks: %s", wire)
	}
}
