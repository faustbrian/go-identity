//go:build integration

package postgres

import (
	"bytes"
	"encoding/base64"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
)

func TestUserAnonymizeExpiredMagicLinkPayloadPointQueryAtScale(t *testing.T) {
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
	expiredAt := time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC)
	liveUntil := time.Date(2099, 1, 1, 0, 0, 0, 0, time.UTC)
	targets := []struct {
		name, state, deployment, purpose string
		expiry                           time.Time
		index                            uint16
		want                             bool
	}{
		{"expired-submitted", "submitted", "test", "identity.magic-link.request", expiredAt, 0, true},
		{"expired-unknown", "outcome-unknown", "test", "identity.magic-link.request", expiredAt, 0, true},
		{"live-submitted", "submitted", "test", "identity.magic-link.request", liveUntil, 0, false},
		{"live-unknown", "outcome-unknown", "test", "identity.magic-link.request", liveUntil, 0, false},
		{"planned", "planned", "test", "identity.magic-link.request", expiredAt, 0, false},
		{"retry-wait", "retry-wait", "test", "identity.magic-link.request", expiredAt, 0, false},
		{"confirmed", "confirmed", "test", "identity.magic-link.request", expiredAt, 0, false},
		{"cancelled", "cancelled", "test", "identity.magic-link.request", expiredAt, 0, false},
		{"another-deployment", "submitted", "other", "identity.magic-link.request", expiredAt, 0, false},
		{"unrelated-purpose", "submitted", "test", "identity.password.reset-request", expiredAt, 0, false},
		{"wrong-tenant", "submitted", "test", "identity.magic-link.request", expiredAt, 0, false},
		{"wrong-command", "submitted", "test", "identity.magic-link.request", expiredAt, 0, false},
		{"wrong-effect", "submitted", "test", "identity.magic-link.request", expiredAt, 0, false},
		{"wrong-index", "submitted", "test", "identity.magic-link.request", expiredAt, 1, false},
		{"absent", "", "test", "identity.magic-link.request", expiredAt, 0, false},
	}
	commands := make([][]byte, len(targets))
	for i, target := range targets {
		command := make([]byte, 16)
		command[0], command[15] = 39, byte(i+1)
		commands[i] = command
		if target.state == "" {
			continue
		}
		original := identity.CommandBinding{TenantID: "tenant-dense", CommandID: identity.CommandID(base64.RawURLEncoding.EncodeToString(command))}
		effect := deliveryEffectID(target.deployment, original, target.index)
		if _, err := conn.Exec(ctx, `WITH claim AS (
 INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 VALUES($1,'tenant-dense',$2,sha256($1),1,decode('a0','hex')) RETURNING *
 ), original AS (
 INSERT INTO identity.commands(command_id,tenant_id,purpose)
 SELECT command_id,tenant_id,purpose FROM claim RETURNING *
 ) INSERT INTO identity.delivery_intents(deployment,tenant_id,effect_id,command_purpose,command_id,effect_index,
 purpose,subject_id,template_id,template_version,provider,provider_version,policy_version,intent_digest,digest_key_version,
 no_op,binding_aad,envelope_key_id,ciphertext,payload_erased_at,state,expires_at,created_at)
 SELECT $3,tenant_id,$4,purpose,command_id,$7::integer,purpose,'synthetic-magic-expiry-flow','magic-link',1,'test-provider',1,1,
 sha256(command_id),1,false,decode('a0','hex'),CASE WHEN $5::text NOT IN ('confirmed','cancelled') THEN 'magic-expiry-plan-envelope' END,
 CASE WHEN $5::text NOT IN ('confirmed','cancelled') THEN decode(repeat('01',384),'hex') END,
 CASE WHEN $5::text IN ('confirmed','cancelled') THEN clock_timestamp() END,$5::text,
 $6::timestamptz,$6::timestamptz-interval '1 minute' FROM original`,
			command, target.purpose, target.deployment, effect, target.state, target.expiry, int32(target.index)); err != nil {
			t.Fatal("populate exact retained magic-link expiry projection", err)
		}
	}
	if _, err := conn.Exec(ctx, `ANALYZE identity.delivery_intents`); err != nil {
		t.Fatal("analyze representative native delivery relation", err)
	}
	var engine, columns, indexes string
	var total, dense int
	if err := conn.QueryRow(ctx, `SELECT version(),
 (SELECT string_agg(column_name||' '||COALESCE(domain_name,udt_name),E'\n' ORDER BY ordinal_position)
 FROM information_schema.columns WHERE table_schema='identity' AND table_name='delivery_intents'),
 (SELECT string_agg(indexdef,E'\n' ORDER BY indexname) FROM pg_indexes
 WHERE schemaname='identity' AND tablename='delivery_intents'),count(*),count(*) FILTER(WHERE tenant_id='tenant-dense')
 FROM identity.delivery_intents`).Scan(&engine, &columns, &indexes, &total, &dense); err != nil || total != 10434 || dense != 10174 {
		t.Fatal("magic-link expiry corpus distribution changed", total, dense, err)
	}
	t.Logf("engine=%s; effects=%d dense-tenant=%d; columns:\n%s\nindexes:\n%s", engine, total, dense, columns, indexes)
	t.Log("New query, no predecessor: each inspected retained origin adds one exact delivery-row locking lookup; an invocation inspects at most 16 origins. The existing Capability-origin read, frozen recipient verifier, per-effect expiry and audit SQL are unchanged. Normal unforced planner, analyzed synthetic ordinary rows, one native connection and no concurrent writers. One-byte synthetic AAD and 384-byte ciphertext model row width only, not authenticated magic-link issuance or recipient classification. One discarded warmup and three warm client samples include transfer/decoding and exclude transaction setup, EXPLAIN and rollback. Every locking sample rolls back; cold caches, contention, complete cleaner latency and production throughput remain unmeasured.")
	for i, target := range targets {
		t.Run(target.name, func(t *testing.T) {
			command := commands[i]
			original := identity.CommandBinding{TenantID: "tenant-dense", CommandID: identity.CommandID(base64.RawURLEncoding.EncodeToString(command))}
			effect := deliveryEffectID("test", original, target.index)
			args := []any{"test", "tenant-dense", effect, command}
			switch target.name {
			case "wrong-tenant":
				args[1] = "tenant-other"
			case "wrong-command":
				args[3] = bytes.Repeat([]byte{0xff}, 16)
			case "wrong-effect":
				args[2] = strings.Repeat("f", 64)
			}
			description, bindings := queuedPayloadPlanBindings(t, ctx, conn.Conn(), expiredMagicLinkPayloadCandidateSQL, args)
			if !slices.Equal(description.ParamOIDs, []uint32{25, 25, 25, 17}) {
				t.Fatal("expiry point query lost native text/text/text/bytea bindings", description.ParamOIDs)
			}
			var samples []time.Duration
			for sample := range 4 {
				tx := beginQueuedPayloadPlanSample(t, ctx, conn.Conn())
				started := time.Now()
				var aad, ciphertext []byte
				var key string
				err := tx.QueryRow(ctx, expiredMagicLinkPayloadCandidateSQL, args...).Scan(&aad, &key, &ciphertext)
				elapsed := time.Since(started)
				rollbackQueuedPayloadPlanSample(t, tx)
				if target.want {
					if err != nil || !bytes.Equal(aad, []byte{0xa0}) || key != "magic-expiry-plan-envelope" || !bytes.Equal(ciphertext, bytes.Repeat([]byte{1}, 384)) {
						t.Fatal("expiry point query crossed original command, deployment, purpose or payload custody", err)
					}
				} else if !errors.Is(err, pgx.ErrNoRows) {
					t.Fatal("expiry point query selected unexpired, queued, terminal, foreign or nonzero-effect custody", err)
				}
				if sample != 0 {
					samples = append(samples, elapsed)
				}
			}
			tx := beginQueuedPayloadPlanSample(t, ctx, conn.Conn())
			plan, wire := explainQueuedPayloadPlan(t, ctx, tx, expiredMagicLinkPayloadCandidateSQL, description, bindings)
			rollbackQueuedPayloadPlanSample(t, tx)
			var returned float64
			if target.want {
				returned = 1
			}
			assertQueuedMagicLinkPayloadPointPlan(t, plan, wire, returned)
			t.Logf("Go bindings=string,string,string,[]byte; warm client samples=%v; instrumented server=%gms; plan=%s", samples, plan.ExecutionTime, wire)
		})
	}
}
