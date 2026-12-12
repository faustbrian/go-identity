//go:build integration

package reference_test

import (
	"context"
	"encoding/base64"
	"net/http"
	"reflect"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v2"
	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-identifier/v2"
	identity "github.com/faustbrian/go-identity"
	deliverypg "github.com/faustbrian/go-identity/delivery/postgres"
	"github.com/faustbrian/go-identity/password"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
	migrations "github.com/faustbrian/go-migrations/v3"
	migrationdb "github.com/faustbrian/go-migrations/v3/postgres"
	primitive "github.com/faustbrian/go-password/v2"
	"github.com/jackc/pgx/v5/stdlib"
)

func TestReferencePostgresUserAnonymizationResetDelivery(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, mfaEnrollment: true, passwordMFA: true, passkey: true, passkeyTOTP: true, passkeySessionHTTP: true,
		userAnonymization: true, anonymizeQueuedResetDelivery: true,
	}, true)
}

func TestReferencePostgresUserAnonymizationPasswordResetRequestOutputs(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, mfaEnrollment: true, passwordMFA: true, passkey: true, passkeyTOTP: true, passkeySessionHTTP: true,
		userAnonymization: true, anonymizeQueuedResetDelivery: true, anonymizePasswordResetRequestOutputs: true,
	}, true)
}

func configureReferenceResetDeliveryAnonymization(c *reference.StoreConfiguration) {
	configureReferenceQueuedDeliveryAnonymization(c)
	c.UserAnonymization.QueuedDelivery.EnableEmailReset = true
}

func installReferenceResetDeliveryAnonymizationIndex(t *testing.T, ctx context.Context, f liveStores, stores reference.StoreSet, features reference.FeatureSet) {
	t.Helper()
	if err := features.Initialize(ctx); err == nil {
		t.Fatal("selected reset delivery cleanup started without its concurrent origin index")
	}
	source, err := stores.UserAnonymizationResetDeliveryMigrationSource()
	if err != nil {
		t.Fatal(err)
	}
	db := stdlib.OpenDBFromPool(f.pool.Raw())
	defer db.Close()
	backend, err := migrationdb.New(db)
	if err != nil {
		t.Fatal(err)
	}
	namespace, err := backend.ForNamespace(reference.UserAnonymizationResetDeliveryIndexNamespace)
	if err != nil {
		t.Fatal(err)
	}
	runner, err := migrations.NewRunner(source, namespace)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := runner.Up(ctx); err != nil {
		t.Fatal("apply the native password-reset delivery origin index", err)
	}
}

func installReferenceResetRequestOutputHistory(t *testing.T, ctx context.Context, f liveStores, stores reference.StoreSet, features reference.FeatureSet) {
	t.Helper()
	if err := features.Initialize(ctx); err == nil {
		t.Fatal("selected reset request output worker initialized after only installing the index")
	}
	source, err := stores.UserAnonymizationPasswordResetRequestOutputMigrationSource()
	if err != nil {
		t.Fatal(err)
	}
	db := stdlib.OpenDBFromPool(f.pool.Raw())
	defer db.Close()
	backend, err := migrationdb.New(db)
	if err != nil {
		t.Fatal(err)
	}
	namespace, err := backend.ForNamespace(reference.UserAnonymizationPasswordResetRequestOutputMigrationNamespace)
	if err != nil {
		t.Fatal(err)
	}
	runner, err := migrations.NewRunner(source, namespace)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := runner.Up(ctx); err != nil {
		t.Fatal("install the native reset request output guard after its real predecessors and index", err)
	}
}

func proveReferenceUserAnonymizationResetDelivery(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, workers reference.WorkerSet, c reference.StoreConfiguration, policy *referenceUserAnonymizationPolicy, client *http.Client, base, origin string, messages <-chan string, durable *referenceResetRequestOutputDurableFixture) {
	t.Helper()
	transport := *client
	transport.Jar = nil
	actorCookies, actorWire := referenceImpersonationAdminPrepared(t, ctx, &transport, base, origin, features, workers, messages, "reset-erasure-admin", nil)
	sessions, err := features.Sessions()
	if err != nil {
		t.Fatal(err)
	}
	actor := organizationHumanFromSession(t, ctx, sessions, actorCookies, actorWire)
	csrf, err := session.ParseCSRFToken(actorWire)
	if err != nil || len(actorCookies) != 1 {
		t.Fatal("original authenticated administrator session unavailable", err)
	}
	admin := reference.AdminUserAnonymizeSession{Cookie: auth.NewBearerCredential(actorCookies[0].Value), CSRF: csrf}
	target := registerReferenceOrganizationHuman(t, ctx, &transport, base, origin, features, workers, messages, "reset-erasure-target")
	if target.user == "" || target.user == actor.user {
		t.Fatal("reset erasure requires a distinct genuinely registered target")
	}

	reset, err := features.PasswordReset()
	if err != nil {
		t.Fatal("selected native email reset owner unavailable", err)
	}
	command, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	key, err := identity.NewIdempotencyKey([]byte("reference-queued-reset-erasure"))
	if err != nil {
		t.Fatal(err)
	}
	caller := authorization.DecisionContext{PolicyRevision: 9, CorrelationID: string(command), Request: authorization.Request{
		Tenant: otpTenant, Subject: authorization.Subject{Kind: authorization.SubjectServiceAccount, ID: "AAAAAAAAAAAAAAAAAAAAAw"},
		Action: "identity.password.reset-request", Resource: authorization.Resource{Type: "identity.request-admission", ID: "identity.password.reset-request"},
		Environment: authorization.Environment{Time: time.Now().UTC()},
	}}
	request := password.ResetRequestRequest{TenantID: otpTenant, CommandID: command,
		Identifier: identifier.Input("reset-erasure-target@example.invalid"), CallbackURL: origin + "/reset",
		IdempotencyKey: key, Caller: caller, Origin: origin, Network: "127.0.0.1", Device: "reference-reset-erasure"}
	accepted, err := reset.ResetRequest(ctx, request)
	if err != nil || accepted.Validate() != nil || !accepted.Accepted || accepted.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("native reset did not commit its neutral acknowledgement", err)
	}
	resetKey, err := base64.RawURLEncoding.Strict().DecodeString(string(accepted.CommandID))
	if err != nil {
		t.Fatal(err)
	}
	deployment := c.Delivery.Enqueue.Custody.Deployment
	var effect string
	var originalQueued bool
	// Registration consumed its own verification mail. Never dispatch the
	// reset: its native grant, not anonymous delivery AAD, owns the target.
	if err := f.pool.Raw().QueryRow(ctx, `SELECT d.effect_id,
 d.state='planned' AND d.ciphertext IS NOT NULL AND d.envelope_key_id IS NOT NULL
 AND d.payload_erased_at IS NULL AND identity.delivery_binding_user(d.binding_aad) IS NULL
 AND EXISTS(SELECT 1 FROM identity.users u JOIN identity.identifiers i USING(tenant_id,user_id)
  WHERE u.tenant_id=$2 AND u.user_id=$4 AND u.status='active' AND u.privacy_disposition='idle' AND NOT u.legal_hold
  AND i.kind='email' AND i.verified AND i.verification_state=$5 AND i.canonical_value=$6)
 AND (SELECT count(*) FROM public.capability_identity_one_use
  WHERE tenant_id=$2 AND subject_id=$4 AND purpose='identity.password.reset-complete' AND origin_command_id=$7)=1
 FROM identity.delivery_intents d JOIN identity.commands c
 ON c.tenant_id=d.tenant_id AND c.purpose=d.command_purpose AND c.command_id=d.command_id
 WHERE d.deployment=$1 AND d.tenant_id=$2 AND d.command_id=$3
 AND d.command_purpose='identity.password.reset-request' AND d.effect_index=0 AND c.state='committed'`,
		deployment, otpTenant, resetKey, string(target.user), int16(identity.VerificationVerified), string(request.Identifier), string(accepted.CommandID)).Scan(&effect, &originalQueued); err != nil || !originalQueued {
		t.Fatal("native reset did not queue the verified target's original anonymous delivery", err)
	}

	policy.admin, policy.target = actor.user, target.user
	owner, err := features.UserAnonymization()
	if err != nil {
		t.Fatal(err)
	}
	secret, err := primitive.NewSecret([]byte("synthetic-registration-password"))
	if err != nil {
		t.Fatal(err)
	}
	defer secret.Destroy()
	privacyKey, err := identity.NewIdempotencyKey([]byte("reference-reset-privacy-admission"))
	if err != nil {
		t.Fatal(err)
	}
	privacyRequest := reference.AdminUserAnonymizeKeyRequest{IdempotencyKey: privacyKey, TenantID: otpTenant,
		TargetID: target.user, Reason: "retention-expired", Password: secret, Network: "127.0.0.1", Device: "reference-reset-privacy"}
	admitted, err := owner.RequestKeyed(ctx, privacyRequest, admin)
	if err != nil || admitted.Outcome != identity.CommitOutcomeCommitted || admitted.Binding.ActorID != identity.ActorID(actor.user) ||
		admitted.Binding.UserID != target.user || admitted.UserAnonymize == nil || admitted.UserAnonymize.LegalHold || admitted.UserAnonymize.Status != identity.RevocationPending {
		t.Fatal("trusted keyed privacy admission did not fence the original reset target", err)
	}
	scope := kernel.UserAnonymizeCascadeScope{TenantID: admitted.Binding.TenantID, UserID: admitted.Binding.UserID,
		CascadeID: admitted.UserAnonymize.CascadeID, Generation: admitted.UserAnonymize.Generation}
	admissionKey, err := base64.RawURLEncoding.Strict().DecodeString(string(admitted.Binding.CommandID))
	if err != nil {
		t.Fatal(err)
	}
	retainedEvidence := func() string {
		t.Helper()
		var digest string
		if err := f.pool.Raw().QueryRow(ctx, `SELECT md5(
 (SELECT jsonb_agg(to_jsonb(c) ORDER BY command_id)::text FROM identity.commands c
  WHERE tenant_id=$1 AND command_id IN ($2,$3)) ||
 (SELECT jsonb_agg(to_jsonb(r) ORDER BY command_id)::text FROM identity.request_key_mappings r
  WHERE tenant_id=$1 AND command_id IN ($2,$3)) ||
 (SELECT jsonb_agg(to_jsonb(g) ORDER BY capability_id)::text FROM public.capability_identity_one_use g
  WHERE tenant_id=$1 AND subject_id=$4 AND origin_command_id=$5) ||
 (SELECT to_jsonb(u)::text FROM identity.users u WHERE tenant_id=$1 AND user_id=$4) ||
 (SELECT to_jsonb(c)::text FROM identity.user_anonymize_cascades c WHERE tenant_id=$1 AND cascade_id=$6 AND generation=$7) ||
 (SELECT jsonb_agg(to_jsonb(c) ORDER BY ordinal)::text FROM identity.user_anonymize_consumers c
  WHERE tenant_id=$1 AND cascade_id=$6 AND generation=$7))`,
			otpTenant, resetKey, admissionKey, string(target.user), string(accepted.CommandID), string(scope.CascadeID), int64(scope.Generation)).Scan(&digest); err != nil {
			t.Fatal("read original reset request, receipts, grant and pending privacy admission", err)
		}
		return digest
	}
	originalEvidence := retainedEvidence()
	worker, err := features.UserAnonymizationQueuedDelivery()
	if err != nil {
		t.Fatal("selected Reference reset delivery erasure unavailable", err)
	}
	erased, err := worker.EraseQueuedEmailReset(ctx, scope, "", 1)
	if err != nil || erased != (deliverypg.UserAnonymizeResetPayloadResult{Erased: 1, NextAfter: accepted.CommandID}) {
		t.Fatal("Reference did not retire exactly the original native reset payload", err)
	}
	var retired, pending, neverProcessed bool
	if err := f.pool.Raw().QueryRow(ctx, `SELECT
 (SELECT state='cancelled' AND ciphertext IS NULL AND envelope_key_id IS NULL AND payload_erased_at IS NOT NULL AND status_version=2
  FROM identity.delivery_intents WHERE deployment=$1 AND tenant_id=$2 AND effect_id=$3),
 EXISTS(SELECT 1 FROM identity.users u JOIN identity.user_anonymize_cascades c USING(tenant_id,user_id)
  WHERE u.tenant_id=$2 AND u.user_id=$4 AND u.status='suspended' AND u.privacy_disposition='anonymization-pending'
  AND c.cascade_id=$5 AND c.generation=$6 AND c.state='pending'),
 NOT EXISTS(SELECT 1 FROM identity.delivery_processing WHERE deployment=$1 AND tenant_id=$2 AND effect_id=$3)`,
		deployment, otpTenant, effect, string(target.user), string(scope.CascadeID), int64(scope.Generation)).Scan(&retired, &pending, &neverProcessed); err != nil || !retired || !pending || !neverProcessed {
		t.Fatal("reset cleanup retained payload custody, processed recovery or completed the account admission", err)
	}
	retiredEvidence := func() string {
		t.Helper()
		var digest string
		if err := f.pool.Raw().QueryRow(ctx, `SELECT md5(to_jsonb(d)::text ||
 COALESCE((SELECT jsonb_agg(to_jsonb(a) ORDER BY record_id)::text FROM audit.records a),''))
 FROM identity.delivery_intents d WHERE deployment=$1 AND tenant_id=$2 AND effect_id=$3`, deployment, otpTenant, effect).Scan(&digest); err != nil {
			t.Fatal("observe retired reset custody and protected audit", err)
		}
		return digest
	}
	beforeRetry := retiredEvidence()
	reopened, err := features.UserAnonymizationQueuedDelivery()
	if err != nil {
		t.Fatal(err)
	}
	if retry, err := reopened.EraseQueuedEmailReset(ctx, scope, "", 1); err != nil ||
		retry != (deliverypg.UserAnonymizeResetPayloadResult{NextAfter: accepted.CommandID}) || retiredEvidence() != beforeRetry {
		t.Fatal("Reference reset cleanup retry changed retired custody or duplicated audit", err)
	}
	if again, err := reset.ResetRequest(ctx, request); err != nil || again != accepted {
		t.Fatal("reset cleanup lost the original keyed reset acknowledgement", err)
	}
	privacyRequest.Password = primitive.Secret{}
	recovered, err := owner.RequestKeyed(ctx, privacyRequest, admin)
	if err != nil || !reflect.DeepEqual(recovered, admitted) || retainedEvidence() != originalEvidence {
		t.Fatal("reset cleanup rewrote original request, receipt, grant or pending privacy evidence", err)
	}
	if c.UserAnonymization.EnablePasswordResetRequestOutputSweep {
		if durable != nil {
			durable.prove(t, ctx, f, features, scope, accepted.CommandID)
		} else {
			proveReferenceResetRequestOutputSweep(t, ctx, f, features, scope, accepted.CommandID)
		}
		if again, err := reset.ResetRequest(ctx, request); err != nil || again != accepted {
			t.Fatal("output disposal lost exact original keyed reset acknowledgement", err)
		}
		query := identity.RecoveryQuery{
			TenantID: request.TenantID, CommandID: accepted.CommandID, AnonymousFlowID: string(request.CommandID),
			ActorID: identity.ActorID(request.Caller.Request.Subject.ID), ActorKind: request.Caller.Request.Subject.Kind,
			OperationID: "identity.password.reset-request",
		}
		if result, err := reset.RecoverResetRequest(ctx, query, request.Caller); err != nil || result != accepted || retiredEvidence() != beforeRetry {
			t.Fatal("output disposal lost original proof-free recovery or changed retired delivery", err)
		}
	}
	select {
	case <-messages:
		t.Fatal("the target's unprocessed reset was delivered during erasure")
	default:
	}
}
