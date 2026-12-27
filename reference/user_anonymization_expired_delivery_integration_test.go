//go:build integration

package reference_test

import (
	"context"
	"encoding/base64"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	deliverypg "github.com/faustbrian/go-identity/delivery/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/reference"
	migrations "github.com/faustbrian/go-migrations/v3"
	migrationdb "github.com/faustbrian/go-migrations/v3/postgres"
	"github.com/jackc/pgx/v5/stdlib"
)

func TestReferencePostgresUserAnonymizationExpiredDelivery(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, mfaEnrollment: true, passwordMFA: true, passkey: true, passkeyTOTP: true, passkeySessionHTTP: true,
		userAnonymization: true, anonymizeExpiredDelivery: true,
	}, true)
}

func configureReferenceExpiredDeliveryAnonymization(c *reference.StoreConfiguration) {
	configureReferenceQueuedDeliveryAnonymization(c)
	c.UserAnonymization.QueuedDelivery.EnableExpiredUncertain = true
	c.Delivery.Enqueue.ReceiptTracking = true
}

func installReferenceExpiredDeliveryAnonymizationIndex(t *testing.T, ctx context.Context, f liveStores, stores reference.StoreSet, features reference.FeatureSet) {
	t.Helper()
	if err := features.Initialize(ctx); err == nil {
		t.Fatal("selected expired delivery cleanup started with only the queued index")
	}
	source, err := stores.UserAnonymizationExpiredDeliveryMigrationSource()
	if err != nil {
		t.Fatal(err)
	}
	db := stdlib.OpenDBFromPool(f.pool.Raw())
	defer db.Close()
	backend, err := migrationdb.New(db)
	if err != nil {
		t.Fatal(err)
	}
	namespace, err := backend.ForNamespace(reference.UserAnonymizationExpiredDeliveryIndexNamespace)
	if err != nil {
		t.Fatal(err)
	}
	runner, err := migrations.NewRunner(source, namespace)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := runner.Up(ctx); err != nil {
		t.Fatal("apply the native expired uncertainty index", err)
	}
	reference.ProveExpiredDeliveryStorageReadiness(t, ctx, f.pool.Raw())
	if _, err := f.pool.Raw().Exec(ctx, `ALTER INDEX identity.identity_delivery_expired_payload_account RENAME TO displaced_expired_delivery_fixture`); err != nil {
		t.Fatal("displace the exact expiry index in the disposable fixture", err)
	}
	defer func() {
		if _, err := f.pool.Raw().Exec(ctx, `ALTER INDEX identity.displaced_expired_delivery_fixture RENAME TO identity_delivery_expired_payload_account`); err != nil {
			t.Error("restore the disposable fixture expiry index", err)
		}
	}()
	if err := features.Initialize(ctx); err == nil {
		t.Fatal("an expiry migration ledger entry cannot substitute for its physical index")
	}
}

type referenceExpiredDeliveryAnonymization struct {
	referenceQueuedDeliveryAnonymization
	expiresAt time.Time
}

func prepareReferenceExpiredDeliveryAnonymization(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, c reference.StoreConfiguration, target organizationTestHuman) referenceExpiredDeliveryAnonymization {
	t.Helper()
	expiresAt := time.Now().UTC().Truncate(time.Microsecond).Add(8 * time.Second)
	queued := enqueueReferenceQueuedDeliveryAnonymization(t, ctx, f, features, c, target, expiresAt)
	tx, err := f.pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	// The native enqueue owns the authenticated message and immutable expiry.
	// Only the ordinary completed uncertain outcome is synthetic; no provider runs.
	tag, err := tx.Exec(ctx, `UPDATE identity.delivery_intents SET state='outcome-unknown'
 WHERE deployment=$1 AND tenant_id=$2 AND effect_id=$3 AND state='planned' AND expires_at=$4`,
		queued.deployment, otpTenant, string(queued.intent), expiresAt)
	if err != nil || tag.RowsAffected() != 1 {
		t.Fatal("retain genuine queued ciphertext as an ordinary uncertain outcome", err)
	}
	for _, statement := range []string{
		`INSERT INTO identity.delivery_processing(deployment,tenant_id,effect_id,generation,attempt_number,policy_digest)
 VALUES($1,$2,$3,1,1,decode(repeat('12',32),'hex'))`,
		`INSERT INTO identity.delivery_attempt_history(deployment,tenant_id,effect_id,generation,attempt_number,worker,started_at,lease_until,outcome,completed_at,completion_digest,provider_reference_digest)
 VALUES($1,$2,$3,1,1,'reference-uncertain-worker',clock_timestamp()-interval '2 seconds',clock_timestamp()-interval '1 second',8,clock_timestamp(),decode(repeat('21',32),'hex'),decode(repeat('22',32),'hex'))`,
		`INSERT INTO identity.delivery_receipts(deployment,tenant_id,effect_id,provider,event_digest,evidence_digest,generation,result_state,advanced,observed_at)
 SELECT deployment,tenant_id,effect_id,provider,sha256(convert_to(effect_id,'UTF8')),decode(repeat('23',32),'hex'),1,8,true,clock_timestamp()
 FROM identity.delivery_intents WHERE deployment=$1 AND tenant_id=$2 AND effect_id=$3`,
	} {
		if _, err := tx.Exec(ctx, statement, queued.deployment, otpTenant, string(queued.intent)); err != nil {
			t.Fatal("persist the disposable uncertain outcome and immutable receipt", err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal("commit the ordinary local uncertain fixture", err)
	}
	return referenceExpiredDeliveryAnonymization{referenceQueuedDeliveryAnonymization: queued, expiresAt: expiresAt}
}

func (q referenceExpiredDeliveryAnonymization) prove(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, admitted identity.CommandResult) {
	t.Helper()
	if admitted.UserAnonymize == nil || !admitted.UserAnonymize.LegalHold || admitted.UserAnonymize.Status != identity.RevocationPending {
		t.Fatal("expired delivery proof requires the genuine original held admission")
	}
	originalAdmission := *admitted.UserAnonymize
	scope := kernel.UserAnonymizeCascadeScope{TenantID: admitted.Binding.TenantID, UserID: admitted.Binding.UserID,
		CascadeID: admitted.UserAnonymize.CascadeID, Generation: admitted.UserAnonymize.Generation}
	worker, err := features.UserAnonymizationQueuedDelivery()
	if err != nil {
		t.Fatal("initialized Reference expired delivery worker", err)
	}
	admissionKey, err := base64.RawURLEncoding.Strict().DecodeString(string(admitted.Binding.CommandID))
	if err != nil {
		t.Fatal(err)
	}
	retainedEvidence := func() string {
		t.Helper()
		var digest string
		if err := f.pool.Raw().QueryRow(ctx, `SELECT md5(
 (SELECT a.result::text FROM identity.commands a WHERE tenant_id=$2 AND purpose=$4 AND command_id=$5) ||
 (SELECT e.result::text FROM identity.commands e WHERE tenant_id=$2 AND purpose=$6 AND command_id=$7) ||
 (SELECT to_jsonb(p)::text FROM identity.delivery_processing p WHERE deployment=$1 AND tenant_id=$2 AND effect_id=$3) ||
 (SELECT to_jsonb(h)::text FROM identity.delivery_attempt_history h WHERE deployment=$1 AND tenant_id=$2 AND effect_id=$3 AND generation=1) ||
 (SELECT to_jsonb(r)::text FROM identity.delivery_receipts r WHERE deployment=$1 AND tenant_id=$2 AND effect_id=$3))`,
			q.deployment, string(scope.TenantID), string(q.intent), identity.UserAnonymizeOperation, admissionKey,
			deliverypg.EnqueueOperation().OperationID, q.commandKey).Scan(&digest); err != nil {
			t.Fatal("read the original admission, enqueue, generation and uncertain receipt", err)
		}
		return digest
	}
	readEffects := func() string {
		t.Helper()
		var digest string
		if err := f.pool.Raw().QueryRow(ctx, `SELECT md5(to_jsonb(d)::text ||
 (SELECT to_jsonb(u)::text FROM identity.users u WHERE tenant_id=$2 AND user_id=$4) ||
 (SELECT to_jsonb(c)::text FROM identity.user_anonymize_cascades c WHERE tenant_id=$2 AND cascade_id=$5 AND generation=$6) ||
 COALESCE((SELECT jsonb_agg(to_jsonb(a) ORDER BY a.record_id)::text FROM audit.records a),''))
 FROM identity.delivery_intents d WHERE deployment=$1 AND tenant_id=$2 AND effect_id=$3`,
			q.deployment, string(scope.TenantID), string(q.intent), string(scope.UserID), string(scope.CascadeID), int64(scope.Generation)).Scan(&digest); err != nil {
			t.Fatal("observe the original payload, pending account and protected audit", err)
		}
		return digest
	}
	originalEvidence := retainedEvidence()
	// Wait to the original authenticated expiry, never rewrite or shorten it.
	wait := time.NewTimer(max(time.Until(q.expiresAt), 0))
	defer wait.Stop()
	select {
	case <-ctx.Done():
		t.Fatal("original delivery expiry exceeded the fixture deadline", ctx.Err())
	case <-wait.C:
	}
	beforeHold := readEffects()
	held, err := worker.EraseExpiredUncertain(ctx, scope, 1)
	if err != nil || held != (deliverypg.UserAnonymizeExpiredPayloadResult{Held: true}) || readEffects() != beforeHold || retainedEvidence() != originalEvidence {
		t.Fatal("the selected Reference worker changed expired uncertain custody under the live hold", err)
	}
	tag, err := f.pool.Raw().Exec(ctx, `UPDATE identity.users SET legal_hold=false,legal_hold_version=legal_hold_version+1
 WHERE tenant_id=$1 AND user_id=$2 AND legal_hold`, string(scope.TenantID), string(scope.UserID))
	if err != nil || tag.RowsAffected() != 1 {
		t.Fatal("release only the disposable target fixture's hold", err)
	}
	erased, err := worker.EraseExpiredUncertain(ctx, scope, 1)
	if err != nil || erased != (deliverypg.UserAnonymizeExpiredPayloadResult{Erased: 1}) {
		t.Fatal("Reference did not erase exactly the target's expired native payload", err)
	}
	var retired, pending bool
	if err := f.pool.Raw().QueryRow(ctx, `SELECT
 (SELECT state='outcome-unknown' AND ciphertext IS NULL AND envelope_key_id IS NULL AND payload_erased_at>=expires_at
  AND expires_at=$7 AND status_version=3 FROM identity.delivery_intents WHERE deployment=$1 AND tenant_id=$2 AND effect_id=$3),
 EXISTS(SELECT 1 FROM identity.users u JOIN identity.user_anonymize_cascades c USING(tenant_id,user_id)
  WHERE u.tenant_id=$2 AND u.user_id=$4 AND u.status='suspended' AND u.privacy_disposition='anonymization-pending'
  AND NOT u.legal_hold AND c.cascade_id=$5 AND c.generation=$6 AND c.state='pending' AND c.legal_hold)`,
		q.deployment, string(scope.TenantID), string(q.intent), string(scope.UserID), string(scope.CascadeID), int64(scope.Generation), q.expiresAt).Scan(&retired, &pending); err != nil || !retired || !pending {
		t.Fatal("expiry cleanup invented a provider outcome or completed the account admission", err)
	}
	reopened, err := features.UserAnonymizationQueuedDelivery()
	if err != nil {
		t.Fatal(err)
	}
	beforeRetry := readEffects()
	if retry, err := reopened.EraseExpiredUncertain(ctx, scope, 1); err != nil || retry != (deliverypg.UserAnonymizeExpiredPayloadResult{}) || readEffects() != beforeRetry {
		t.Fatal("Reference expiry retry changed retired ciphertext or duplicated protected audit", err)
	}
	if retainedEvidence() != originalEvidence || *admitted.UserAnonymize != originalAdmission {
		t.Fatal("expiry cleanup rewrote original receipts, uncertainty, generation or historical held admission")
	}
	if f.deliveryCompletionProof {
		proveReferenceDeliveryCompletion(t, ctx, f, features, f.config, admitted)
	}
}
