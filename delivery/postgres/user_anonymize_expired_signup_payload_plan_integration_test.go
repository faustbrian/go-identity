//go:build integration

package postgres

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/jackc/pgx/v5"
)

func TestUserAnonymizeExpiredSignupPayloadPointQueryAtScale(t *testing.T) {
	ctx, pool := intentDatabase(t)
	history, err := (kernel.PasswordRegistrationMigrationSource{Base: kernel.MigrationSource{}, Version: 10}).Load(ctx)
	if err != nil {
		t.Fatal("load original signup registration schema", err)
	}
	if _, err := pool.Exec(ctx, history[len(history)-1].UpSQL()+attemptSchemaSQL+stateSchemaSQL); err != nil {
		t.Fatal("install original signup ownership and delivery state", err)
	}
	conn, err := pool.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Release()
	seedQueuedSignupPayloadPlanCorpus(t, ctx, conn.Conn())
	expiredAt := time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC)
	liveUntil := time.Date(2099, 1, 1, 0, 0, 0, 0, time.UTC)
	targets := []struct {
		name, tenant, account, deployment, state string
		expiry                                   time.Time
		hasEffect, want                          bool
	}{
		{"dense-submitted", "signup-dense", "expiry-submitted", "test", "submitted", expiredAt, true, true},
		{"dense-unknown", "signup-dense", "expiry-unknown", "test", "outcome-unknown", expiredAt, true, true},
		{"sparse-submitted", "signup-sparse", "expiry-submitted", "test", "submitted", expiredAt, true, true},
		{"sparse-unknown", "signup-sparse", "expiry-unknown", "test", "outcome-unknown", expiredAt, true, true},
		{"live-submitted", "signup-dense", "live-submitted", "test", "submitted", liveUntil, true, false},
		{"live-unknown", "signup-dense", "live-unknown", "test", "outcome-unknown", liveUntil, true, false},
		{"queued", "signup-dense", "expiry-queued", "test", "planned", expiredAt, true, false},
		{"retry-wait", "signup-dense", "expiry-retry", "test", "retry-wait", expiredAt, true, false},
		{"other-deployment", "signup-dense", "expiry-other", "other", "submitted", expiredAt, true, false},
		{"missing-effect", "signup-dense", "expiry-missing", "test", "submitted", expiredAt, false, false},
		{"absent-account", "signup-dense", "absent-account", "test", "", expiredAt, false, false},
		{"absent-tenant", "signup-absent", "expiry-submitted", "test", "", expiredAt, false, false},
	}
	want := make(map[[2]string]queuedSignupPayloadPlanRow)
	for _, target := range targets {
		if target.state == "" {
			continue
		}
		row := seedExpiredSignupPayloadPlanTarget(t, ctx, conn.Conn(), target.tenant, target.account, target.deployment, target.state, target.expiry, target.hasEffect)
		if target.want {
			want[[2]string{target.tenant, target.account}] = row
		}
	}
	if _, err := conn.Exec(ctx, `ANALYZE identity.registration_bindings;
 ANALYZE identity.commands; ANALYZE identity.delivery_intents`); err != nil {
		t.Fatal("analyze representative original signup ownership and delivery rows", err)
	}
	var engine, columns, indexes string
	var registrations, dense, sparse, commands, effects, unrelated int
	if err := conn.QueryRow(ctx, `SELECT version(),
 (SELECT string_agg(table_name||'.'||column_name||' '||COALESCE(domain_name,udt_name),E'\n' ORDER BY table_name,ordinal_position)
 FROM information_schema.columns WHERE table_schema='identity' AND table_name IN ('registration_bindings','commands','delivery_intents')),
 (SELECT string_agg(indexdef,E'\n' ORDER BY tablename,indexname) FROM pg_indexes
 WHERE schemaname='identity' AND tablename IN ('registration_bindings','commands','delivery_intents')),
 (SELECT count(*) FROM identity.registration_bindings),
 (SELECT count(*) FROM identity.registration_bindings WHERE tenant_id='signup-dense'),
 (SELECT count(*) FROM identity.registration_bindings WHERE tenant_id='signup-sparse'),
 (SELECT count(*) FROM identity.commands),(SELECT count(*) FROM identity.delivery_intents),
 (SELECT count(*) FROM identity.delivery_intents WHERE deployment='test' AND tenant_id='signup-dense'
 AND command_purpose='identity.user.create' AND subject_id='user-9000')`).Scan(
		&engine, &columns, &indexes, &registrations, &dense, &sparse, &commands, &effects, &unrelated); err != nil ||
		registrations != 10110 || dense != 10008 || sparse != 102 || commands != 12110 || effects != 12108 || unrelated != 2000 {
		t.Fatal("expired signup scale or tenant skew changed", registrations, dense, sparse, commands, effects, unrelated, err)
	}
	t.Logf("engine=%s; registrations=%d dense=%d sparse=%d commands=%d effects=%d unrelated-dense-profile=%d; columns:\n%s\nindexes:\n%s",
		engine, registrations, dense, sparse, commands, effects, unrelated, columns, indexes)
	t.Log("New query, no predecessor: one unique original-registration lookup and one committed command/effect-zero lookup, no expiry index or account-wide delivery scan. Existing admission, per-effect expiry and audit SQL are unchanged. Normal unforced planner, analyzed synthetic ordinary rows, native pgx string bindings, one connection and no concurrent writers. Canonical anonymous AAD with 384-byte synthetic ciphertext proves projection and width, not authenticated signup or erasure. One discarded warmup and three warm client samples include transfer/decoding, exclude transaction setup, EXPLAIN and rollback. Every locking sample rolls back; cold-cache, contention and full cleaner latency remain unmeasured.")
	for _, target := range targets {
		t.Run(target.name, func(t *testing.T) {
			args := []any{"test", target.tenant, target.account}
			description, bindings := queuedPayloadPlanBindings(t, ctx, conn.Conn(), expiredSignupPayloadCandidateSQL, args)
			expected := want[[2]string{target.tenant, target.account}]
			var samples []time.Duration
			for sample := range 4 {
				tx := beginQueuedPayloadPlanSample(t, ctx, conn.Conn())
				started := time.Now()
				var effect, key string
				var command, aad, ciphertext []byte
				err := tx.QueryRow(ctx, expiredSignupPayloadCandidateSQL, args...).Scan(&effect, &command, &aad, &key, &ciphertext)
				elapsed := time.Since(started)
				rollbackQueuedPayloadPlanSample(t, tx)
				if target.want {
					if err != nil || effect != expected.effect || !bytes.Equal(command, expected.command) ||
						!bytes.Equal(aad, expected.aad) || key != "expiry-plan-envelope" || !bytes.Equal(ciphertext, bytes.Repeat([]byte{1}, 384)) {
						t.Fatal("expired signup selection crossed original registration, effect or custody boundary", err)
					}
				} else if !errors.Is(err, pgx.ErrNoRows) {
					t.Fatal("expired signup selection included live, queued, absent or foreign custody", err)
				}
				if sample != 0 {
					samples = append(samples, elapsed)
				}
			}
			tx := beginQueuedPayloadPlanSample(t, ctx, conn.Conn())
			plan, wire := explainQueuedPayloadPlan(t, ctx, tx, expiredSignupPayloadCandidateSQL, description, bindings)
			rollbackQueuedPayloadPlanSample(t, tx)
			var returned float64
			if target.want {
				returned = 1
			}
			assertQueuedSignupPayloadPointPlan(t, plan, wire, returned, target.name == "absent-tenant")
			t.Logf("Go bindings=string,string,string; synthetic args=%v; warm client samples=%v; instrumented server=%gms; plan=%s",
				args, samples, plan.ExecutionTime, wire)
		})
	}
}

func seedExpiredSignupPayloadPlanTarget(t *testing.T, ctx context.Context, conn *pgx.Conn, tenant, account, deployment, state string, expiry time.Time, hasEffect bool) queuedSignupPayloadPlanRow {
	t.Helper()
	key := sha256.Sum256([]byte("expired-signup-plan:" + tenant + ":" + account))
	_, b, _ := custodyFixture(t)
	b.Deployment, b.Command.TenantID = deployment, identity.TenantID(tenant)
	b.Command.CommandID = identity.CommandID(base64.RawURLEncoding.EncodeToString(key[:16]))
	b.Command.OperationID, b.Command.UserID, b.Command.AnonymousFlowID = "identity.password.signup", "", "flow-"+account
	b.Intent.SubjectID, b.Intent.Purpose = b.Command.AnonymousFlowID, "identity.email.verification-request"
	b.Intent.EffectID, b.Intent.ExpiresAt, b.Intent.IntentDigest = deliveryEffectID(deployment, b.Command, 0), expiry, key
	aad, err := custodyContext(b, true)
	if err != nil {
		t.Fatal("encode original signup anonymous custody projection", err)
	}
	if _, err := conn.Exec(ctx, `WITH claim AS (
 INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 VALUES($1,$2,'identity.password.signup',sha256($1),1,decode('a0','hex')) RETURNING *
 ), original AS (
 INSERT INTO identity.commands(command_id,tenant_id,purpose,state,generation,attempt,lease_owner,lease_until,heartbeat_at,
 created_at,updated_at,result_version,terminal_class,result,terminal_at)
 SELECT command_id,tenant_id,purpose,'committed',1,1,command_id,statement_timestamp(),statement_timestamp(),statement_timestamp(),
 statement_timestamp(),1,'committed',decode('a0','hex'),statement_timestamp() FROM claim RETURNING *
 ) INSERT INTO identity.registration_bindings(tenant_id,purpose,command_id,user_id,identifier_id,credential_id)
 SELECT tenant_id,purpose,command_id,$3::text::identity.directory_id,
 ('identifier-'||$3::text)::identity.directory_id,('credential-'||$3::text)::identity.directory_id
 FROM original`, key[:16:16], tenant, account); err != nil {
		t.Fatal("persist original committed signup registration target", err)
	}
	if hasEffect {
		if _, err := conn.Exec(ctx, `INSERT INTO identity.delivery_intents(deployment,tenant_id,effect_id,command_purpose,command_id,effect_index,
 purpose,subject_id,template_id,template_version,provider,provider_version,policy_version,intent_digest,digest_key_version,
 no_op,binding_aad,envelope_key_id,ciphertext,state,expires_at,created_at)
 VALUES($1,$2,$3,'identity.password.signup',$4,0,'identity.email.verification-request',$5,'verify',1,'test-provider',1,1,$6,1,
 false,$7,'expiry-plan-envelope',decode(repeat('01',384),'hex'),$8,$9::timestamptz,$9::timestamptz-interval '1 minute')`,
			deployment, tenant, b.Intent.EffectID, key[:16:16], b.Intent.SubjectID, key[:], aad.AdditionalData(), state, expiry); err != nil {
			t.Fatal("persist retained original verification message projection", err)
		}
	}
	return queuedSignupPayloadPlanRow{effect: b.Intent.EffectID, command: key[:16:16], aad: aad.AdditionalData()}
}
