//go:build integration

package postgres

import (
	"context"
	"encoding/binary"
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/delivery"
	kernel "github.com/faustbrian/go-identity/postgres"
	secretenvelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestUserAnonymizeExpiredUncertaintyErasesCustodyWithoutInventingProviderOutcome(t *testing.T) {
	ctx, pool, owned, custody, binding, _ := anonymizePayloadFixture(t)
	for _, sql := range []string{receiptSchemaSQL, reconciliationSchemaSQL, reconciliationCommandSchemaSQL, reconciliationQuerySchemaSQL} {
		if _, err := pool.Exec(ctx, sql); err != nil {
			t.Fatal("install retained provider outcome and cursor custody", err)
		}
	}
	var expired []preparedIntent
	for n, state := range []string{"submitted", "outcome-unknown"} {
		expired = append(expired, seedExpiredPrivacyPayload(t, ctx, pool, custody.store, binding, uint16(n+4), state))
	}
	seedExpiredPrivacyCursor(t, ctx, pool, custody.store.codec, expired[1].binding)
	config := UserAnonymizePayloadConfig{
		MaximumDuration:        2 * time.Second,
		ConsumerContract:       kernel.StatusConsumerContract{Version: 1, Fingerprint: [32]byte{17}},
		RetentionPolicyVersion: 1, AuditActorID: "worker-service",
		AuditCorrelationID: "privacy-expiry", AuditPolicyID: "privacy-policy", AuditPolicyVersion: 1,
	}
	scope := admitPayloadAnonymization(t, ctx, pool, binding, config)
	cleaner, err := NewUserAnonymizePayloadCleaner(owned, custody, config)
	if err != nil {
		t.Fatal(err)
	}
	history, err := (UserAnonymizeExpiredPayloadMigrationSource{Version: 506}).Load(ctx)
	if err != nil || len(history) != 1 {
		t.Fatal(err)
	}
	unchanged := anonymizePayloadDigest(t, ctx, pool, false)
	held, err := cleaner.EraseExpiredUncertain(ctx, scope, 1)
	if err != nil || !held.Held || held.Erased != 0 || held.DueRemaining {
		t.Fatal("live lawful hold must retain expired uncertain custody", err)
	}
	if anonymizePayloadDigest(t, ctx, pool, false) != unchanged {
		t.Fatal("held invocation changed retained payloads or admission")
	}
	if _, err := pool.Exec(ctx, `UPDATE identity.users SET legal_hold=false,legal_hold_version=legal_hold_version+1 WHERE tenant_id=$1 AND user_id=$2`, string(scope.TenantID), string(scope.UserID)); err != nil {
		t.Fatal(err)
	}
	assertUnmigrated := func() {
		t.Helper()
		result, err := cleaner.EraseExpiredUncertain(ctx, scope, 1)
		if !errors.Is(err, delivery.ErrUnavailable) || result != (UserAnonymizeExpiredPayloadResult{}) || anonymizePayloadDigest(t, ctx, pool, false) != unchanged {
			t.Fatal("incomplete migration must fail closed without retiring custody", err)
		}
	}
	assertUnmigrated()
	queued, err := (UserAnonymizePayloadMigrationSource{Version: 504, IndexVersion: 505}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, queued[0].UpSQL()); err != nil {
		t.Fatal("install original account projection without queued index", err)
	}
	assertUnmigrated()
	if _, err := pool.Exec(ctx, history[0].UpSQL()); err != nil {
		t.Fatal("install independent expired uncertainty index", err)
	}
	immutable := anonymizePayloadDigest(t, ctx, pool, true)
	providerEvidence := func() string {
		t.Helper()
		var digest string
		if err := pool.QueryRow(ctx, `SELECT md5(
 COALESCE((SELECT jsonb_agg(to_jsonb(p) ORDER BY effect_id)::text FROM identity.delivery_processing p),'')||
 COALESCE((SELECT jsonb_agg(to_jsonb(h) ORDER BY effect_id,generation)::text FROM identity.delivery_attempt_history h),'')||
 COALESCE((SELECT jsonb_agg(to_jsonb(r) ORDER BY event_digest)::text FROM identity.delivery_receipts r),'')||
 COALESCE((SELECT jsonb_agg(to_jsonb(c) ORDER BY effect_id,step)::text FROM identity.delivery_reconciliation_checkpoints c),'')||
 COALESCE((SELECT jsonb_agg(to_jsonb(c) ORDER BY effect_id)::text FROM identity.delivery_reconciliation_cursors c),''))`).Scan(&digest); err != nil {
			t.Fatal("read original generation, outcomes and recoverable cursor custody", err)
		}
		return digest
	}
	evidenceBefore := providerEvidence()
	first, err := cleaner.EraseExpiredUncertain(ctx, scope, 1)
	if err != nil || first.Held || first.Erased != 1 || !first.DueRemaining {
		t.Fatal("first batch must erase only one due payload and report due work", err)
	}
	var retained, erased int
	if err := pool.QueryRow(ctx, `SELECT count(*) FILTER(WHERE ciphertext IS NOT NULL),count(*) FILTER(WHERE ciphertext IS NULL AND envelope_key_id IS NULL AND payload_erased_at>=expires_at)
 FROM identity.delivery_intents WHERE command_id=$1 AND effect_index IN (4,5)`, anonymizePayloadCommandKey(t, binding.CommandID)).Scan(&retained, &erased); err != nil || retained != 1 || erased != 1 {
		t.Fatal("bounded batch did not erase actual expired ciphertext and key custody", err)
	}
	last, err := cleaner.EraseExpiredUncertain(ctx, scope, 1)
	if err != nil || last.Held || last.Erased != 1 || last.DueRemaining {
		t.Fatal("final due batch must not treat live uncertainty as due", err)
	}
	for n, state := range []string{"submitted", "outcome-unknown"} {
		var preserved bool
		if err := pool.QueryRow(ctx, `SELECT state=$2 AND ciphertext IS NULL AND envelope_key_id IS NULL AND payload_erased_at>=expires_at AND status_version=2
 FROM identity.delivery_intents WHERE effect_id=$1`, expired[n].binding.Intent.EffectID, state).Scan(&preserved); err != nil || !preserved {
			t.Fatal("expiry must erase custody without asserting a provider outcome", err)
		}
		assertWorkerAudit(t, ctx, pool, delivery.IntentID(expired[n].binding.Intent.EffectID), "identity.delivery.attempt", 1, 2)
	}
	var live int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM identity.delivery_intents WHERE ciphertext IS NOT NULL AND
 ((command_id=$1 AND effect_index IN (0,1) AND state='planned' AND status_version=1) OR
  (command_id=$1 AND effect_index IN (2,3) AND state IN ('submitted','outcome-unknown') AND status_version=2) OR
  (command_id<>$1 AND status_version=1))`, anonymizePayloadCommandKey(t, binding.CommandID)).Scan(&live); err != nil || live != 7 {
		t.Fatal("expiry cleanup changed queued, live uncertain, anonymous or unrelated custody", err)
	}
	if anonymizePayloadDigest(t, ctx, pool, true) != immutable || providerEvidence() != evidenceBefore {
		t.Fatal("expiry cleanup changed immutable admission, generations, outcomes or provider cursor custody")
	}
	beforeRetry := anonymizePayloadDigest(t, ctx, pool, false)
	retry, err := cleaner.EraseExpiredUncertain(ctx, scope, 1)
	if err != nil || retry != (UserAnonymizeExpiredPayloadResult{}) || anonymizePayloadDigest(t, ctx, pool, false) != beforeRetry || providerEvidence() != evidenceBefore {
		t.Fatal("bounded retry changed retired payloads, original receipts or audit", err)
	}
}

// Historical fixtures must begin with the expired authenticated binding: the
// installed trigger forbids rewriting expiry, and ordinary admission correctly
// refuses new expired effects. This test-only initial persistence uses the same
// codec framing and envelope service without invoking a delivery provider.
func seedExpiredPrivacyPayload(t *testing.T, ctx context.Context, pool *pgxpool.Pool, store *intentStore, command identity.CommandBinding, index uint16, state string) preparedIntent {
	t.Helper()
	_, b, message := custodyFixture(t)
	b.Command, b.Deployment = command, store.deployment
	b.Intent.EffectIndex = index
	b.Intent.EffectID = deliveryEffectID(b.Deployment, command, index)
	b.Intent.SubjectID = "historical-effect-subject"
	b.Intent.ExpiresAt = time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)
	plain, err := encodePayload(message)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(plain)
	key := store.codec.keys[b.DigestKeyVersion]
	logical, err := custodyContext(b, false)
	if err != nil {
		t.Fatal(err)
	}
	b.Intent.IntentDigest = custodyMAC(key, "identity-delivery-logical-v1", logical.AdditionalData(), plain)
	aad, err := custodyContext(b, true)
	if err != nil {
		t.Fatal(err)
	}
	encrypted, err := store.codec.service.Encrypt(ctx, secretenvelope.EncryptRequest{Plaintext: plain, KeyReference: "envelope-a", Context: aad})
	if err != nil {
		t.Fatal("encrypt genuine historical fixture", err)
	}
	wire, err := encrypted.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	ciphertext := make([]byte, 9, 9+len(wire)+32)
	copy(ciphertext, custodyHeader)
	binary.BigEndian.PutUint32(ciphertext[5:9], b.DigestKeyVersion)
	ciphertext = append(ciphertext, wire...)
	mac := custodyMAC(key, "identity-delivery-custody-v1", aad.AdditionalData(), ciphertext)
	ciphertext = append(ciphertext, mac[:]...)
	envelope := kernel.DeliveryEnvelope{EffectIndex: index, KeyID: "envelope-a", Ciphertext: ciphertext}
	if err := store.codec.verify(b, envelope); err != nil {
		t.Fatal("historical fixture must authenticate before persistence", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO identity.delivery_intents(deployment,tenant_id,effect_id,command_purpose,command_id,effect_index,
 purpose,subject_id,template_id,template_version,provider,provider_version,policy_version,intent_digest,digest_key_version,
 no_op,binding_aad,envelope_key_id,ciphertext,state,expires_at,created_at)
 VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,1,$10,1,1,$11,1,false,$12,$13,$14,$15,$16::timestamptz,$16::timestamptz-interval '1 minute')`,
		b.Deployment, string(command.TenantID), b.Intent.EffectID, command.OperationID, anonymizePayloadCommandKey(t, command.CommandID), int32(index),
		b.Intent.Purpose, b.Intent.SubjectID, b.Intent.TemplateID, b.Provider, b.Intent.IntentDigest[:], aad.AdditionalData(), envelope.KeyID, envelope.Ciphertext, state, b.Intent.ExpiresAt); err != nil {
		t.Fatal("persist original expired fixture with installed constraints", err)
	}
	for _, statement := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO identity.delivery_processing(deployment,tenant_id,effect_id,generation,attempt_number,policy_digest)
 VALUES($1,$2,$3,3,2,decode(repeat('12',32),'hex'))`, []any{b.Deployment, string(command.TenantID), b.Intent.EffectID}},
		{`INSERT INTO identity.delivery_attempt_history(deployment,tenant_id,effect_id,generation,attempt_number,worker,started_at,lease_until,outcome,completed_at,completion_digest,provider_reference_digest)
 VALUES($1,$2,$3,3,2,'historical-worker',$4::timestamptz-interval '30 seconds',$4::timestamptz-interval '10 seconds',8,$4::timestamptz-interval '20 seconds',decode(repeat('21',32),'hex'),decode(repeat('22',32),'hex'))`, []any{b.Deployment, string(command.TenantID), b.Intent.EffectID, b.Intent.ExpiresAt}},
		{`INSERT INTO identity.delivery_receipts(deployment,tenant_id,effect_id,provider,event_digest,evidence_digest,generation,result_state,advanced,observed_at)
 VALUES($1,$2,$3,$5,sha256(convert_to($3,'UTF8')),decode(repeat('23',32),'hex'),3,8,false,$4::timestamptz-interval '20 seconds')`, []any{b.Deployment, string(command.TenantID), b.Intent.EffectID, b.Intent.ExpiresAt, b.Provider}},
	} {
		if _, err := pool.Exec(ctx, statement.sql, statement.args...); err != nil {
			t.Fatal("persist historical uncertainty and immutable provider outcome", err)
		}
	}
	return preparedIntent{binding: b, envelope: envelope, aad: aad.AdditionalData()}
}

func seedExpiredPrivacyCursor(t *testing.T, ctx context.Context, pool *pgxpool.Pool, codec *payloadCodec, binding payloadBinding) {
	t.Helper()
	scope := reconciliationCursorScope{Deployment: binding.Deployment, Tenant: string(binding.Command.TenantID), Subject: binding.Intent.SubjectID,
		Effect: binding.Intent.EffectID, Provider: binding.Provider, ProviderVersion: 1, Generation: 3, Step: 1}
	cursor := "synthetic-retained-provider-progress"
	scope.Digest = reconciliationCursorDigest(codec.keys[1], scope, cursor)
	envelope, err := sealReconciliationCursor(ctx, codec, scope, cursor, "envelope-a", 1)
	if err != nil {
		t.Fatal("encrypt ordinary retained provider cursor", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO identity.delivery_reconciliation_checkpoints(deployment,tenant_id,effect_id,generation,step,provider,event_digest,before_digest,after_digest)
 VALUES($1,$2,$3,3,1,$4,sha256(convert_to($3,'UTF8')),decode(repeat('24',32),'hex'),$5)`, scope.Deployment, scope.Tenant, scope.Effect, scope.Provider, scope.Digest[:]); err != nil {
		t.Fatal("persist original provider reconciliation checkpoint", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO identity.delivery_reconciliation_cursors(deployment,tenant_id,effect_id,generation,step,provider,provider_version,cursor_digest,key_id,digest_key_version,ciphertext)
 VALUES($1,$2,$3,3,1,$4,1,$5,$6,$7,$8)`, scope.Deployment, scope.Tenant, scope.Effect, scope.Provider, scope.Digest[:], envelope.KeyID, int64(envelope.KeyVersion), envelope.Wire); err != nil {
		t.Fatal("persist original cursor at immutable reconciliation checkpoint", err)
	}
}
