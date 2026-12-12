//go:build integration

package postgres

import (
	"encoding/base64"
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
)

func TestUserAnonymizeExpiredResetPayloadPointQueryAtScale(t *testing.T) {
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
	expiredAt := time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC)
	liveUntil := time.Date(2099, 1, 1, 0, 0, 0, 0, time.UTC)
	targets := []struct {
		name, state, deployment string
		expiry                  time.Time
		want                    bool
	}{
		{"expired-submitted", "submitted", "test", expiredAt, true},
		{"expired-unknown", "outcome-unknown", "test", expiredAt, true},
		{"live-submitted", "submitted", "test", liveUntil, false},
		{"live-unknown", "outcome-unknown", "test", liveUntil, false},
		{"queued", "planned", "test", expiredAt, false},
		{"another-deployment", "submitted", "other", expiredAt, false},
		{"missing", "", "test", expiredAt, false},
	}
	commands := make([][]byte, len(targets))
	for i, target := range targets {
		command := make([]byte, 16)
		command[0], command[15] = 38, byte(i+1)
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
 INSERT INTO identity.commands(command_id,tenant_id,purpose,state,generation,attempt,lease_owner,lease_until,heartbeat_at,
 created_at,updated_at,result_version,terminal_class,result,terminal_at)
 SELECT command_id,tenant_id,purpose,'committed',1,1,command_id,statement_timestamp(),statement_timestamp(),statement_timestamp(),
 statement_timestamp(),1,'committed',decode('a0','hex'),statement_timestamp() FROM claim RETURNING *
 ) INSERT INTO identity.delivery_intents(deployment,tenant_id,effect_id,command_purpose,command_id,effect_index,
 purpose,subject_id,template_id,template_version,provider,provider_version,policy_version,intent_digest,digest_key_version,
 no_op,binding_aad,envelope_key_id,ciphertext,state,expires_at,created_at)
 SELECT $2,tenant_id,$3,purpose,command_id,0,purpose,'synthetic-flow','reset',1,'test-provider',1,1,sha256(command_id),1,
 false,decode('a0','hex'),'envelope-plan',decode(repeat('01',384),'hex'),$4,$5::timestamptz,$5::timestamptz-interval '1 minute'
 FROM original`, command, target.deployment, effect, target.state, target.expiry); err != nil {
			t.Fatal("populate exact retained reset effect and committed command", err)
		}
	}
	if _, err := conn.Exec(ctx, `ANALYZE identity.commands; ANALYZE identity.delivery_intents`); err != nil {
		t.Fatal("analyze typed delivery and command relations", err)
	}
	var engine, columns, indexes string
	var total, dense int
	if err := conn.QueryRow(ctx, `SELECT version(),
 (SELECT string_agg(table_name||'.'||column_name||' '||COALESCE(domain_name,udt_name),E'\n' ORDER BY table_name,ordinal_position)
 FROM information_schema.columns WHERE table_schema='identity' AND table_name IN ('commands','delivery_intents')),
 (SELECT string_agg(indexdef,E'\n' ORDER BY indexname) FROM pg_indexes
 WHERE schemaname='identity' AND tablename IN ('commands','delivery_intents')),
 count(*),count(*) FILTER(WHERE tenant_id='tenant-dense')
 FROM identity.delivery_intents`).Scan(&engine, &columns, &indexes, &total, &dense); err != nil {
		t.Fatal("read representative point-query schema and distribution", err)
	}
	t.Logf("engine=%s; rows=%d dense-tenant=%d; columns:\n%s\nindexes:\n%s", engine, total, dense, columns, indexes)
	t.Log("Synthetic point-query evidence only: canonical command keys, real native constraints and 384-byte ciphertext, not authenticated reset issuance or Capability-origin authority. New query reuses existing unique command/effect and command primary indexes; no schema or index writes are added. One discarded warmup and three warm client samples include transfer/decoding and exclude transaction setup, EXPLAIN and rollback. No concurrent writers or end-to-end cleaner latency is measured.")
	for i, target := range targets {
		t.Run(target.name, func(t *testing.T) {
			command := commands[i]
			original := identity.CommandBinding{TenantID: tenant, CommandID: identity.CommandID(base64.RawURLEncoding.EncodeToString(command))}
			effect := deliveryEffectID("test", original, 0)
			args := []any{"test", tenant, command}
			description, bindings := queuedPayloadPlanBindings(t, ctx, conn.Conn(), expiredResetPayloadCandidateSQL, args)
			var samples []time.Duration
			for sample := range 4 {
				tx := beginQueuedPayloadPlanSample(t, ctx, conn.Conn())
				started := time.Now()
				var got, key string
				var aad, ciphertext []byte
				err := tx.QueryRow(ctx, expiredResetPayloadCandidateSQL, args...).Scan(&got, &aad, &key, &ciphertext)
				elapsed := time.Since(started)
				rollbackQueuedPayloadPlanSample(t, tx)
				if (target.want && (err != nil || got != effect || len(aad) != 1 || aad[0] != 0xa0 || len(ciphertext) != 384)) ||
					(!target.want && !errors.Is(err, pgx.ErrNoRows)) {
					t.Fatal("expired reset point projection crossed state, expiry or deployment boundary", err)
				}
				if sample != 0 {
					samples = append(samples, elapsed)
				}
			}
			tx := beginQueuedPayloadPlanSample(t, ctx, conn.Conn())
			plan, wire := explainQueuedPayloadPlan(t, ctx, tx, expiredResetPayloadCandidateSQL, description, bindings)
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
