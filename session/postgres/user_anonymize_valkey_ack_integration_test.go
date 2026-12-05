//go:build integration

package postgres

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/jackc/pgx/v5/pgconn"
)

func TestAnonymizedSessionCacheCompletionAcknowledgesOnlyExhaustedNativePrefix(t *testing.T) {
	ctx, pool, _ := anonymousSessionDatabase(t)
	installDisposedSessionRecoveryHistory(t, ctx, pool)
	const tenant, subject = "cache-ack-tenant", "target"
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version)
 VALUES('cache-ack-tenant','target','active',1),('cache-ack-tenant','neighbor','active',1),
 ('cache-ack-foreign','target','active',1);
 INSERT INTO session_store.session_issuances(tenant_id,command_id,purpose,user_id,session_id,family_id,binding_digest,record_digest)
 SELECT tenant,substring(sha256(convert_to(tenant||':'||id,'UTF8')) for 16),'identity.session.issue',owner,id,id||'-family',
 sha256(convert_to(tenant||':'||id,'UTF8')),sha256(convert_to(tenant||':'||id,'UTF8'))
 FROM (VALUES ('cache-ack-tenant','target','session-aa'),('cache-ack-tenant','target','session-ab'),
 ('cache-ack-tenant','target','session-ac'),('cache-ack-tenant','neighbor','session-bb'),
 ('cache-ack-foreign','target','session-zz')) candidates(tenant,owner,id)`); err != nil {
		t.Fatal("seed scoped retained native issuance targets without live payloads", err)
	}
	cascade, err := identity.NewCascadeID()
	if err != nil {
		t.Fatal(err)
	}
	seedDisposedUpdateRecoveryAdmission(t, ctx, pool, tenant, subject, cascade)
	contract := kernel.StatusConsumerContract{Version: 1, Fingerprint: [32]byte{0x71}}
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.user_anonymize_consumers
 (tenant_id,cascade_id,generation,ordinal,consumer_id,contract_version,contract_fingerprint)
 VALUES($1,$2,1,1,'identity/session/valkey',1,$3)`, tenant, string(cascade), contract.Fingerprint[:]); err != nil {
		t.Fatal("retain the separate frozen cache consumer", err)
	}
	if _, err := pool.Raw().Exec(ctx, `UPDATE identity.users SET legal_hold=true,legal_hold_version=legal_hold_version+1,privacy_epoch=privacy_epoch+1
 WHERE tenant_id=$1 AND user_id=$2`, tenant, subject); err != nil {
		t.Fatal("place the disposable current hold through its native version shape", err)
	}
	applySessionCompletionFixtureMigrations(t, ctx, pool, []migrations.Source{
		UserAnonymizeCacheTargetMigrationSource{Schema: "session_store", Version: 184},
		UserAnonymizeCacheInvalidationMigrationSource{Schema: "session_store", Version: 185},
		UserAnonymizeCacheAcknowledgementMigrationSource{Schema: "session_store", Version: 186},
	})
	scope := kernel.UserAnonymizeCascadeScope{TenantID: tenant, UserID: subject, CascadeID: cascade, Generation: 1}
	config := Config{Schema: "session_store", MaximumDuration: 4 * time.Second}
	var calls []string
	failure := "session-ab"
	cacheEffect := func(_ context.Context, selected identity.TenantID, id string) error {
		if selected != tenant || !slices.Contains([]string{"session-aa", "session-ab", "session-ac"}, id) {
			t.Error("cache acknowledgement journey selected another tenant or subject")
			return errors.New("test cache target scope mismatch")
		}
		calls = append(calls, id)
		if id == failure {
			return errors.New("test unconfirmed cache outcome")
		}
		return nil
	}
	newInvalidator := func(projection [32]byte) *AnonymizedSessionCacheInvalidator {
		t.Helper()
		worker, err := NewAnonymizedSessionCacheInvalidator(pool, config, contract, 7,
			testAnonymizationCacheProjection{digest: projection, effect: cacheEffect})
		if err != nil {
			t.Fatal(err)
		}
		return worker
	}
	projection := [32]byte{0x62}
	invalidator := newInvalidator(projection)
	key, err := identity.NewLifecycleAcknowledgementEvidenceKey(5, [32]byte{0x51})
	if err != nil {
		t.Fatal(err)
	}
	completionConfig := SessionCacheAnonymizationCompletionConfiguration{CurrentKeyVersion: 5,
		RetainedKeys: map[uint32]identity.LifecycleAcknowledgementEvidenceKey{5: key}}
	completion, err := NewAnonymizedSessionCacheCompletion(invalidator, completionConfig)
	if err != nil {
		t.Fatal(err)
	}
	var originalUser, originalOwnerConsumer string
	if err := pool.Raw().QueryRow(ctx, `SELECT
 (SELECT to_jsonb(u)::text FROM identity.users u WHERE tenant_id=$1 AND user_id=$2),
 (SELECT to_jsonb(m)::text FROM identity.user_anonymize_consumers m
 WHERE tenant_id=$1 AND cascade_id=$3 AND generation=1 AND consumer_id='identity/session')`,
		tenant, subject, string(cascade)).Scan(&originalUser, &originalOwnerConsumer); err != nil {
		t.Fatal("snapshot the held account and separate owner consumer", err)
	}
	assertNoAcknowledgement := func() {
		t.Helper()
		if result, err := completion.Complete(ctx, scope); err != nil || result.State != SessionCacheAnonymizationRemaining || result.Acknowledgement.Valid() {
			t.Fatal("absent or partial progress became an applied cache acknowledgement", err)
		}
		if ack, err := completion.Status(ctx, scope); !errors.Is(err, ErrRecordAbsent) || ack.Valid() {
			t.Fatal("an absent cache acknowledgement became historical completion", err)
		}
		var persisted bool
		if err := pool.Raw().QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM session_store.user_anonymize_cache_acknowledgements
 WHERE tenant_id=$1 AND cascade_id=$2 AND generation=1)`, tenant, string(cascade)).Scan(&persisted); err != nil || persisted {
			t.Fatal("unconfirmed progress persisted acknowledgement evidence", err)
		}
	}
	assertNoAcknowledgement()
	if len(calls) != 0 {
		t.Fatal("completion must not invalidate or enumerate through the cache seam")
	}
	partial := SessionCacheInvalidationProgress{Revision: 1, Confirmed: 1}
	if got, err := invalidator.Invalidate(ctx, scope, 3); err == nil || got != partial || !slices.Equal(calls, []string{"session-aa", "session-ab"}) {
		t.Fatal("the native invalidator did not retain only the confirmed prefix", got, err)
	}
	assertNoAcknowledgement()
	if !slices.Equal(calls, []string{"session-aa", "session-ab"}) {
		t.Fatal("completion repeated a cache effect before exhaustion")
	}
	failure = ""
	exhausted := SessionCacheInvalidationProgress{Revision: 2, Confirmed: 3, Exhausted: true}
	if got, err := invalidator.Invalidate(ctx, scope, 3); err != nil || got != exhausted || !slices.Equal(calls, []string{"session-aa", "session-ab", "session-ab", "session-ac"}) {
		t.Fatal("native retry did not exhaust the exact original retained targets", got, err)
	}
	first, err := completion.Complete(ctx, scope)
	if err != nil || first.State != SessionCacheAnonymizationApplied || !first.Acknowledgement.Valid() {
		t.Fatal("held account's exhausted authority-invalidation prefix was not acknowledged", err)
	}
	r := first.Acknowledgement.Record()
	var trigger string
	if err := pool.Raw().QueryRow(ctx, `SELECT trigger_event_id FROM identity.user_anonymize_cascades
 WHERE tenant_id=$1 AND cascade_id=$2 AND generation=1`, tenant, string(cascade)).Scan(&trigger); err != nil {
		t.Fatal(err)
	}
	if r.CascadeID != cascade || r.Generation != 1 || r.ConsumerID != "identity/session/valkey" || r.ContractVersion != contract.Version ||
		r.EventProfile != identity.LifecycleEventKernelLifecycleSHA256V1 || r.EventID != trigger || r.EventSchemaMajor != 1 || r.EventSchemaMinor != 0 ||
		r.CheckpointVersion != exhausted.Revision || r.MutationVersion != exhausted.Revision || r.Status != identity.LifecycleAcknowledgementApplied ||
		r.LimitationCode != "" || r.EvidenceKeyVersion != 5 {
		t.Fatal("cache acknowledgement did not bind the exact native consumer, trigger and exhausted revision")
	}
	originalWire, err := first.Acknowledgement.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	assertExact := func(ack identity.LifecycleAcknowledgementV1, err error) {
		t.Helper()
		if err != nil || !ack.Valid() || ack.Record() != first.Acknowledgement.Record() {
			t.Fatal("retry or retained-key rotation changed the original cache evidence", err)
		}
		wire, err := ack.MarshalBinary()
		if err != nil || !bytes.Equal(wire, originalWire) {
			t.Fatal("original cache acknowledgement bytes were not retained exactly", err)
		}
	}
	retry, err := completion.Complete(ctx, scope)
	if err != nil || retry.State != SessionCacheAnonymizationApplied {
		t.Fatal("exact completed retry did not recover its prior acknowledgement", err)
	}
	assertExact(retry.Acknowledgement, nil)
	newKey, err := identity.NewLifecycleAcknowledgementEvidenceKey(6, [32]byte{0x61})
	if err != nil {
		t.Fatal(err)
	}
	completionConfig.CurrentKeyVersion = 6
	completionConfig.RetainedKeys[6] = newKey
	restarted, err := NewAnonymizedSessionCacheCompletion(invalidator, completionConfig)
	if err != nil {
		t.Fatal(err)
	}
	assertExact(restarted.Status(ctx, scope))
	rotated, err := restarted.Complete(ctx, scope)
	if err != nil || rotated.State != SessionCacheAnonymizationApplied {
		t.Fatal("retained-key retry did not preserve the original applied outcome", err)
	}
	assertExact(rotated.Acknowledgement, nil)
	for _, kind := range []string{"foreign-tenant", "foreign-user", "stale-generation"} {
		wrong := scope
		switch kind {
		case "foreign-tenant":
			wrong.TenantID = "cache-ack-foreign"
		case "foreign-user":
			wrong.UserID = "neighbor"
		case "stale-generation":
			wrong.Generation++
		}
		if got, err := restarted.Complete(ctx, wrong); err == nil || got.State != "" || got.Acknowledgement.Valid() {
			t.Fatal("foreign or stale admission produced an applied outcome", kind, err)
		}
		if ack, err := restarted.Status(ctx, wrong); !errors.Is(err, ErrRecordAbsent) || ack.Valid() {
			t.Fatal("foreign or stale scope read another cache acknowledgement", kind, err)
		}
	}
	replacement, err := NewAnonymizedSessionCacheCompletion(newInvalidator([32]byte{0x63}), completionConfig)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := replacement.Complete(ctx, scope); err == nil || got.State != "" || got.Acknowledgement.Valid() {
		t.Fatal("a replacement projection reused the original cache acknowledgement", err)
	}
	if ack, err := replacement.Status(ctx, scope); err == nil || ack.Valid() {
		t.Fatal("historical cache evidence crossed configured projections", err)
	}
	_, err = pool.Raw().Exec(ctx, `UPDATE session_store.user_anonymize_cache_acknowledgements
 SET occurred_at=occurred_at+interval '1 second' WHERE tenant_id=$1 AND cascade_id=$2 AND generation=1`, tenant, string(cascade))
	pgErr, ok := errors.AsType[*pgconn.PgError](err)
	if !ok || pgErr.Code != "23514" || pgErr.ConstraintName != "user_anonymize_cache_acknowledgement_guard" {
		t.Fatal("the real storage guard allowed cache acknowledgement rewriting", err)
	}
	assertExact(restarted.Status(ctx, scope))
	var storedWire, storedProjection []byte
	var revision, keyVersion int64
	if err := pool.Raw().QueryRow(ctx, `SELECT acknowledgement,projection_digest,progress_revision,key_version
 FROM session_store.user_anonymize_cache_acknowledgements WHERE tenant_id=$1 AND cascade_id=$2 AND generation=1`,
		tenant, string(cascade)).Scan(&storedWire, &storedProjection, &revision, &keyVersion); err != nil || !bytes.Equal(storedWire, originalWire) ||
		!bytes.Equal(storedProjection, projection[:]) || revision != 2 || keyVersion != 5 {
		t.Fatal("stored cache acknowledgement changed its original projection, revision, key or bytes", err)
	}
	var currentUser, currentOwnerConsumer, state string
	var acknowledgements, progressRows, consumers, issuances int
	if err := pool.Raw().QueryRow(ctx, `SELECT
 (SELECT to_jsonb(u)::text FROM identity.users u WHERE tenant_id=$1 AND user_id=$2),
 (SELECT to_jsonb(m)::text FROM identity.user_anonymize_consumers m WHERE tenant_id=$1 AND cascade_id=$3 AND generation=1 AND consumer_id='identity/session'),
 (SELECT state FROM identity.user_anonymize_cascades WHERE tenant_id=$1 AND cascade_id=$3 AND generation=1),
 (SELECT count(*) FROM session_store.user_anonymize_cache_acknowledgements),
 (SELECT count(*) FROM session_store.user_anonymize_cache_progress),
 (SELECT count(*) FROM identity.user_anonymize_consumers WHERE tenant_id=$1 AND cascade_id=$3 AND generation=1),
 (SELECT count(*) FROM session_store.session_issuances)`, tenant, subject, string(cascade)).Scan(
		&currentUser, &currentOwnerConsumer, &state, &acknowledgements, &progressRows, &consumers, &issuances); err != nil ||
		currentUser != originalUser || currentOwnerConsumer != originalOwnerConsumer || state != "pending" || acknowledgements != 1 || progressRows != 1 || consumers != 2 || issuances != 5 {
		t.Fatal("cache acknowledgement changed the held account, owner consumer, retained targets or generation outcome", err)
	}
	if !slices.Equal(calls, []string{"session-aa", "session-ab", "session-ab", "session-ac"}) {
		t.Fatal("completion, status, rotation or rejection performed another cache effect")
	}
}
