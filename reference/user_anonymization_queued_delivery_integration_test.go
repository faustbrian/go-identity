//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/delivery"
	deliverypg "github.com/faustbrian/go-identity/delivery/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/reference"
	migrations "github.com/faustbrian/go-migrations/v3"
	migrationdb "github.com/faustbrian/go-migrations/v3/postgres"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
	"github.com/jackc/pgx/v5/stdlib"
)

func TestReferencePostgresUserAnonymizationQueuedDelivery(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, mfaEnrollment: true, passwordMFA: true, passkey: true, passkeyTOTP: true, passkeySessionHTTP: true,
		userAnonymization: true, anonymizeQueuedDelivery: true,
	}, true)
}

func configureReferenceQueuedDeliveryAnonymization(c *reference.StoreConfiguration) {
	c.UserAnonymization.QueuedDelivery = &reference.UserAnonymizationQueuedDeliveryConfig{
		AuditActorID: "reference-delivery-cleanup", AuditCorrelationID: "reference-delivery-erasure",
		AuditPolicyID: "reference-privacy-cleanup", AuditPolicyVersion: 9,
	}
}

func installReferenceQueuedDeliveryAnonymizationIndex(t *testing.T, ctx context.Context, f liveStores, stores reference.StoreSet, features reference.FeatureSet) {
	t.Helper()
	if err := features.Initialize(ctx); err == nil {
		t.Fatal("selected queued delivery cleanup started without its concurrent index")
	}
	source, err := stores.UserAnonymizationQueuedDeliveryMigrationSource()
	if err != nil {
		t.Fatal(err)
	}
	db := stdlib.OpenDBFromPool(f.pool.Raw())
	defer db.Close()
	backend, err := migrationdb.New(db)
	if err != nil {
		t.Fatal(err)
	}
	namespace, err := backend.ForNamespace(reference.UserAnonymizationQueuedDeliveryIndexNamespace)
	if err != nil {
		t.Fatal(err)
	}
	runner, err := migrations.NewRunner(source, namespace)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := runner.Up(ctx); err != nil {
		t.Fatal("apply delivery's native concurrent index", err)
	}
	reference.ProveQueuedDeliveryStorageReadiness(t, ctx, f.pool.Raw())
	if _, err := f.pool.Raw().Exec(ctx, `ALTER INDEX identity.identity_delivery_payload_account RENAME TO displaced_queued_delivery_fixture`); err != nil {
		t.Fatal("displace the exact index in the disposable fixture", err)
	}
	defer func() {
		if _, err := f.pool.Raw().Exec(ctx, `ALTER INDEX identity.displaced_queued_delivery_fixture RENAME TO identity_delivery_payload_account`); err != nil {
			t.Error("restore the disposable fixture index", err)
		}
	}()
	if err := features.Initialize(ctx); err == nil {
		t.Fatal("a migration ledger entry cannot substitute for the physical index")
	}
}

type referenceQueuedDeliveryAnonymization struct {
	deployment string
	intent     delivery.IntentID
	commandKey []byte
}

// This trusted test policy admits one genuine signed-in target's native enqueue;
// it is neither an authentication implementation nor a public endpoint policy.
type referenceQueuedDeliveryPolicy struct {
	user        identity.UserID
	policy      uint64
	correlation string
}

func (p referenceQueuedDeliveryPolicy) Decide(ctx context.Context, dc authorization.DecisionContext) (authorization.Decision, error) {
	if err := ctx.Err(); err != nil {
		return authorization.Decision{}, err
	}
	r := dc.Request
	outcome := authorization.Deny
	if r.Tenant == otpTenant && dc.PolicyRevision == authorization.Revision(p.policy) && dc.CorrelationID == p.correlation &&
		r.Action == authorization.Action(deliverypg.EnqueueOperation().OperationID) && r.Subject.Kind == authorization.SubjectUser &&
		r.Subject.ID == authorization.SubjectID(p.user) && r.Resource.Type == "identity.user" && r.Resource.ID == authorization.ResourceID(p.user) {
		outcome = authorization.Allow
	}
	return authorization.Decision{Outcome: outcome, Revision: dc.PolicyRevision}, nil
}

func prepareReferenceQueuedDeliveryAnonymization(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, c reference.StoreConfiguration, target organizationTestHuman) referenceQueuedDeliveryAnonymization {
	t.Helper()
	return enqueueReferenceQueuedDeliveryAnonymization(t, ctx, f, features, c, target, time.Now().UTC().Truncate(time.Microsecond).Add(10*time.Minute))
}

func enqueueReferenceQueuedDeliveryAnonymization(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, c reference.StoreConfiguration, target organizationTestHuman, expiresAt time.Time) referenceQueuedDeliveryAnonymization {
	t.Helper()
	if worker, err := features.UserAnonymizationQueuedDelivery(); err != nil || worker == nil {
		t.Fatal("selected initialized Reference delivery cleanup is unavailable", err)
	}
	var identifier identity.IdentifierID
	if err := f.pool.Raw().QueryRow(ctx, `SELECT identifier_id FROM identity.identifiers
 WHERE tenant_id=$1 AND user_id=$2 AND kind='email' AND verified
 AND verification_state=$3 AND canonical_value=$4`, otpTenant, string(target.user), int16(identity.VerificationVerified), "anonymization-target@example.invalid").Scan(&identifier); err != nil {
		t.Fatal("the genuine target has no verified signup email", err)
	}
	// otpGraphConfiguration owns this synthetic retained fixture key. The native
	// service still discovers the verified recipient and creates all ciphertext.
	keys, err := keyring.New(map[string][]byte{"issue-envelope": bytes.Repeat([]byte{0x71}, 32)})
	if err != nil {
		t.Fatal(err)
	}
	crypto, err := envelope.NewService(keys)
	if err != nil {
		t.Fatal(err)
	}
	config := c.Delivery.Enqueue
	const correlation = "reference-queued-delivery"
	owner, err := deliverypg.NewEnqueueService(ctx, f.pool, config, crypto,
		referenceQueuedDeliveryPolicy{user: target.user, policy: config.PolicyVersion, correlation: correlation}, c.Delivery.Templates)
	if err != nil {
		t.Fatal("compose the unchanged native enqueue owner", err)
	}
	id, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	op := deliverypg.EnqueueOperation()
	binding := identity.CommandBinding{CommandID: id, TenantID: otpTenant, UserID: target.user,
		ActorID: identity.ActorID(target.user), ActorKind: authorization.SubjectUser,
		OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: op.SchemaVersion,
		PolicyID: config.PolicyID, PolicyVersion: config.PolicyVersion, CorrelationID: correlation}
	request := deliverypg.EnqueueCommandRequest{
		Binding: binding, IdentifierID: identifier, ProviderConfigVersion: 1,
		ActorScope: authorization.DecisionContext{PolicyRevision: authorization.Revision(config.PolicyVersion), CorrelationID: correlation,
			Request: authorization.Request{Tenant: otpTenant, Action: authorization.Action(op.OperationID),
				Subject:  authorization.Subject{Kind: authorization.SubjectUser, ID: authorization.SubjectID(target.user)},
				Resource: authorization.Resource{Type: "identity.user", ID: authorization.ResourceID(target.user)}}},
		Message: delivery.Message{Purpose: "security-notice", Channel: delivery.ChannelEmail,
			TemplateID: "otp-code", TemplateVersion: 1, LocaleChain: []string{"en"},
			Variables: []delivery.TemplateVariable{{Name: "code", Kind: "code", CodeValue: "synthetic-retained-notice", Sensitive: true}}},
		IdempotencyKey: "reference-queued-delivery-erasure", ExpiresAt: expiresAt,
	}
	queued, err := owner.Enqueue(ctx, request)
	if err != nil || queued.State != delivery.CommitCommitted || !queued.Queued || queued.NoOpEquivalent || queued.IntentID == "" {
		t.Fatal("native enqueue did not commit real queued target custody", err)
	}
	if retry, err := owner.Enqueue(ctx, request); err != nil || retry != queued {
		t.Fatal("ordinary enqueue retry did not retain the exact original intent", err)
	}
	commandKey, err := base64.RawURLEncoding.Strict().DecodeString(string(id))
	if err != nil {
		t.Fatal(err)
	}
	fixture := referenceQueuedDeliveryAnonymization{deployment: config.Custody.Deployment, intent: queued.IntentID, commandKey: commandKey}
	var retained bool
	if err := f.pool.Raw().QueryRow(ctx, `SELECT state='planned' AND ciphertext IS NOT NULL AND envelope_key_id IS NOT NULL
 AND payload_erased_at IS NULL AND identity.delivery_binding_user(binding_aad)=$4 AND command_id=$5
 FROM identity.delivery_intents WHERE deployment=$1 AND tenant_id=$2 AND effect_id=$3`,
		fixture.deployment, otpTenant, string(fixture.intent), string(target.user), commandKey).Scan(&retained); err != nil || !retained {
		t.Fatal("real queued ciphertext does not belong to the target's original native command", err)
	}
	return fixture
}

func (q referenceQueuedDeliveryAnonymization) prove(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, admitted identity.CommandResult) {
	t.Helper()
	if admitted.UserAnonymize == nil || !admitted.UserAnonymize.LegalHold || admitted.UserAnonymize.Status != identity.RevocationPending {
		t.Fatal("queued delivery proof requires the genuine original held admission")
	}
	originalAdmission := *admitted.UserAnonymize
	scope := kernel.UserAnonymizeCascadeScope{TenantID: admitted.Binding.TenantID, UserID: admitted.Binding.UserID,
		CascadeID: admitted.UserAnonymize.CascadeID, Generation: admitted.UserAnonymize.Generation}
	worker, err := features.UserAnonymizationQueuedDelivery()
	if err != nil {
		t.Fatal("initialized Reference queued delivery worker", err)
	}
	if expired, err := worker.EraseExpiredUncertain(ctx, scope, 1); err == nil || expired.Erased != 0 {
		t.Fatal("the queued-only worker enabled expiry erasure", err)
	}
	if signup, err := worker.EraseQueuedSignup(ctx, scope); err == nil || signup.Erased != 0 {
		t.Fatal("the queued-only worker enabled signup erasure", err)
	}
	admissionKey, err := base64.RawURLEncoding.Strict().DecodeString(string(admitted.Binding.CommandID))
	if err != nil {
		t.Fatal(err)
	}
	readReceipts := func() ([]byte, []byte) {
		t.Helper()
		var admission, enqueue []byte
		if err := f.pool.Raw().QueryRow(ctx, `SELECT a.result,e.result FROM identity.commands a,identity.commands e
 WHERE a.tenant_id=$1 AND a.purpose=$2 AND a.command_id=$3
 AND e.tenant_id=$1 AND e.purpose=$4 AND e.command_id=$5`, string(scope.TenantID), identity.UserAnonymizeOperation,
			admissionKey, deliverypg.EnqueueOperation().OperationID, q.commandKey).Scan(&admission, &enqueue); err != nil {
			t.Fatal("read both original committed receipts", err)
		}
		return admission, enqueue
	}
	originalReceipt, originalEnqueue := readReceipts()
	readEffects := func() string {
		t.Helper()
		var digest string
		if err := f.pool.Raw().QueryRow(ctx, `SELECT md5(to_jsonb(d)::text ||
 COALESCE((SELECT to_jsonb(p)::text FROM identity.delivery_processing p
  WHERE p.deployment=d.deployment AND p.tenant_id=d.tenant_id AND p.effect_id=d.effect_id),'') ||
 (SELECT to_jsonb(u)::text FROM identity.users u WHERE u.tenant_id=$2 AND u.user_id=$4) ||
 (SELECT to_jsonb(c)::text FROM identity.user_anonymize_cascades c
  WHERE c.tenant_id=$2 AND c.cascade_id=$5 AND c.generation=$6) ||
 COALESCE((SELECT jsonb_agg(to_jsonb(a) ORDER BY a.record_id)::text FROM audit.records a),''))
 FROM identity.delivery_intents d WHERE deployment=$1 AND tenant_id=$2 AND effect_id=$3`,
			q.deployment, string(scope.TenantID), string(q.intent), string(scope.UserID), string(scope.CascadeID), int64(scope.Generation)).Scan(&digest); err != nil {
			t.Fatal("observe original queued payload and protected audit state", err)
		}
		return digest
	}
	beforeHold := readEffects()
	held, err := worker.EraseQueued(ctx, scope, 1)
	if err != nil || held != (deliverypg.UserAnonymizePayloadResult{Held: true}) || readEffects() != beforeHold {
		t.Fatal("the selected Reference worker changed custody under the live lawful hold", err)
	}
	tag, err := f.pool.Raw().Exec(ctx, `UPDATE identity.users SET legal_hold=false,legal_hold_version=legal_hold_version+1
 WHERE tenant_id=$1 AND user_id=$2 AND legal_hold`, string(scope.TenantID), string(scope.UserID))
	if err != nil || tag.RowsAffected() != 1 {
		t.Fatal("release only the disposable target fixture's hold", err)
	}
	erased, err := worker.EraseQueued(ctx, scope, 1)
	if err != nil || erased != (deliverypg.UserAnonymizePayloadResult{Erased: 1}) {
		t.Fatal("Reference did not erase exactly the target's queued native payload", err)
	}
	var retired, pending bool
	if err := f.pool.Raw().QueryRow(ctx, `SELECT
 (SELECT state='cancelled' AND ciphertext IS NULL AND envelope_key_id IS NULL AND payload_erased_at IS NOT NULL AND status_version=2
  FROM identity.delivery_intents WHERE deployment=$1 AND tenant_id=$2 AND effect_id=$3),
 EXISTS(SELECT 1 FROM identity.users u JOIN identity.user_anonymize_cascades c USING(tenant_id,user_id)
  WHERE u.tenant_id=$2 AND u.user_id=$4 AND u.status='suspended' AND u.privacy_disposition='anonymization-pending'
  AND NOT u.legal_hold AND c.cascade_id=$5 AND c.generation=$6 AND c.state='pending' AND c.legal_hold)`,
		q.deployment, string(scope.TenantID), string(q.intent), string(scope.UserID), string(scope.CascadeID), int64(scope.Generation)).Scan(&retired, &pending); err != nil || !retired || !pending {
		t.Fatal("queued ciphertext was not erased independently of the original pending account admission", err)
	}
	reopened, err := features.UserAnonymizationQueuedDelivery()
	if err != nil {
		t.Fatal(err)
	}
	beforeRetry := readEffects()
	if retry, err := reopened.EraseQueued(ctx, scope, 1); err != nil || retry != (deliverypg.UserAnonymizePayloadResult{}) || readEffects() != beforeRetry {
		t.Fatal("exact Reference retry changed retired custody or duplicated protected audit", err)
	}
	retainedReceipt, retainedEnqueue := readReceipts()
	if !bytes.Equal(retainedReceipt, originalReceipt) || !bytes.Equal(retainedEnqueue, originalEnqueue) || *admitted.UserAnonymize != originalAdmission {
		t.Fatal("queued cleanup rewrote an original receipt or its historical held result")
	}
}
