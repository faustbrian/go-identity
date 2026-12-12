//go:build integration

package passwordpostgres

import (
	"context"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-audit"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/delivery"
	deliverypg "github.com/faustbrian/go-identity/delivery/postgres"
	"github.com/faustbrian/go-identity/password"
	kernel "github.com/faustbrian/go-identity/postgres"
	database "github.com/faustbrian/go-postgres"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
)

func TestUserAnonymizeExpiredSignupDeliveryErasureNative(t *testing.T) {
	testNativeSigninPhaseIntegration(t, "user anonymize expired signup delivery", testUserAnonymizeExpiredSignupDeliveryErasure)
}

func testUserAnonymizeExpiredSignupDeliveryErasure(t *testing.T, ctx context.Context, pool *database.Pool, service *SignupService, config SignupConfig, keys *keyring.Provider, fresh func(string, byte) password.SignupRequest) {
	t.Helper()
	history, err := (deliverypg.MigrationSource{Base: kernel.MigrationSource{}, Version: 20, WorkerVersion: 23, PolicyVersion: 24, KeyedVersion: 25, StateVersion: 26}).Load(ctx)
	if err != nil {
		t.Fatal("load the native signup worker and protected state profile", err)
	}
	for _, migration := range history {
		if migration.Version() > 22 {
			if _, err := pool.Raw().Exec(ctx, migration.UpSQL()); err != nil {
				t.Fatal("install the native signup worker and protected state profile", err)
			}
		}
	}
	queue := newSignupDeliveryWorkerService(t, ctx, pool, config, keys)
	shortConfig := config
	shortConfig.Verification.Lifetime = 5 * time.Second
	short, err := NewSignupService(pool, shortConfig, keys)
	if err != nil {
		t.Fatal("compose native signup with an original short verification lifetime", err)
	}
	request := fresh("expired-signup-delivery@example.test", 'X')
	original, err := short.Signup(ctx, request)
	if err != nil || original.Validate() != nil || original.Outcome != identity.CommitOutcomeCommitted || !original.VerificationRequired {
		t.Fatal("native short-lived signup did not commit verification custody", err)
	}
	command := base64Command(t, original.Recovery)
	query, _, _ := original.Recovery.Bindings()
	var subject, effect string
	var aad []byte
	var expires time.Time
	if err := pool.Raw().QueryRow(ctx, `SELECT b.user_id,d.effect_id,d.binding_aad,d.expires_at
 FROM identity.registration_bindings b
 JOIN identity.commands j USING(tenant_id,purpose,command_id)
 JOIN identity.delivery_intents d ON (d.tenant_id,d.command_purpose,d.command_id)=(j.tenant_id,j.purpose,j.command_id)
 JOIN public.capability_identity_one_use c ON c.tenant_id=b.tenant_id AND c.origin_command_id=$3
 AND c.subject_id=b.user_id AND c.expires_at=d.expires_at
 WHERE b.tenant_id=$1 AND b.command_id=$2 AND j.purpose='identity.password.signup' AND j.state='committed'
 AND d.effect_index=0 AND NOT d.no_op AND d.state='planned'
 AND d.ciphertext IS NOT NULL AND d.envelope_key_id IS NOT NULL`, string(request.TenantID), command, string(query.CommandID)).Scan(&subject, &effect, &aad, &expires); err != nil {
		t.Fatal("native registration did not retain its committed original command, issued account and expiry", err)
	}
	bound := readSignupDeliveryAAD(t, aad)
	if bound["profile"] != "identity-delivery-payload-anonymous-v1" || bound["user"] != "" ||
		bound["anonymous_flow"] != string(request.PreAuthID) || bound["subject"] != string(request.PreAuthID) ||
		bound["command"] != string(query.CommandID) || bound["tenant"] != string(request.TenantID) ||
		bound["operation"] != "identity.password.signup" || bound["effect"] != effect || bound["effect_index"] != "0" ||
		bound["purpose"] != "identity.email.verification-request" || bound["no_op"] != "false" {
		t.Fatal("native short signup did not retain its original anonymous-flow delivery binding")
	}
	calls := 0
	worker, err := queue.NewWorker(deliverypg.WorkerConfig{
		Scope: authorization.DecisionContext{PolicyRevision: 3, CorrelationID: "signup-expiry-worker", Request: authorization.Request{
			Tenant: authorization.TenantID(request.TenantID), Action: "identity.delivery.process",
			Subject:  authorization.Subject{ID: "signup-expiry-worker", Kind: authorization.SubjectServiceAccount},
			Resource: authorization.Resource{Type: "identity.delivery-worker", ID: "signup-expiry-worker"},
		}}, ProviderConfigVersion: config.Delivery.ProviderVersion,
	}, signupDeliveryRetrySender(func(_ context.Context, attempt delivery.Attempt) (delivery.DeliveryResult, error) {
		calls++
		if string(attempt.IntentID) != effect || attempt.IdempotencyKey != effect || attempt.Generation != 1 ||
			attempt.TenantID != delivery.TenantID(request.TenantID) || attempt.Recipient != string(request.Email) ||
			!attempt.ValidUntil.Equal(expires) || !strings.HasPrefix(attempt.Body, "Verify: "+config.Delivery.Endpoint+"?") {
			t.Error("native worker did not authenticate and open the exact original short signup message")
		}
		// A truncated response is not a provider outcome. The actual Worker
		// normalizes this transport failure and commits the original attempt.
		return delivery.DeliveryResult{}, io.ErrUnexpectedEOF
	}))
	if err != nil {
		t.Fatal("compose the native audited signup worker with a failing provider port", err)
	}
	processed, err := worker.ProcessOne(ctx)
	if !errors.Is(err, delivery.ErrOutcomeUnknown) || !processed.Claimed || string(processed.IntentID) != effect ||
		processed.Completion.Commit != delivery.CommitCommitted || processed.Completion.State != delivery.StateOutcomeUnknown || calls != 1 {
		t.Fatal("native signup transport ambiguity did not commit its exact uncertain attempt", err)
	}
	// Do not run a worker again: its ordinary expiry sweep would correctly own
	// that cleanup instead of exercising the anonymization consumer below.
	neutralRequest := fresh(string(request.Email), 'Y')
	neutral, err := short.Signup(ctx, neutralRequest)
	if err != nil || neutral.Validate() != nil || neutral.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("native occupied-address signup did not retain neutral history", err)
	}
	unrelatedRequest := fresh("unrelated-expired-signup-delivery@example.test", 'Z')
	unrelated, err := service.Signup(ctx, unrelatedRequest)
	if err != nil || unrelated.Validate() != nil || unrelated.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("native unrelated signup did not retain its own queued delivery", err)
	}
	scope, pin := userAnonymizeMaterialPendingFixture(t, ctx, pool, password.CredentialKey{TenantID: request.TenantID, SubjectID: identity.UserID(subject)}, command)
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.user_anonymize_consumers
 (tenant_id,cascade_id,generation,ordinal,consumer_id,contract_version,contract_fingerprint)
 VALUES($1,$2,1,1,'identity/delivery',$3,$4)`, string(scope.TenantID), string(scope.CascadeID), int64(pin.Contract.Version), pin.Contract.Fingerprint[:]); err != nil {
		t.Fatal("select the exact trusted delivery consumer admission", err)
	}
	cleaner, err := deliverypg.NewUserAnonymizePayloadCleaner(pool, config.Delivery.Owner, deliverypg.UserAnonymizePayloadConfig{
		MaximumDuration: 2 * time.Second, ConsumerContract: pin.Contract, RetentionPolicyVersion: pin.RetentionPolicyVersion,
		AuditActorID: "worker-service", AuditCorrelationID: "expired-signup-privacy", AuditPolicyID: "privacy-policy", AuditPolicyVersion: 1,
	})
	if err != nil {
		t.Fatal("compose expired signup cleanup with its original retained custody owner", err)
	}
	if wait := time.Until(expires); wait > 0 {
		timer := time.NewTimer(wait)
		defer timer.Stop()
		select {
		case <-timer.C:
		case <-ctx.Done():
			t.Fatal("native signup did not reach its original stored expiry within the fixture deadline")
		}
	}
	read := func(result password.SignupResult) signupDeliveryCustodySnapshot {
		t.Helper()
		return readSignupDeliveryCustody(t, ctx, pool, request.TenantID, base64Command(t, result.Recovery))
	}
	before, neutralBefore, unrelatedBefore := read(original), read(neutral), read(unrelated)
	journalBefore := readSignupDeliveryJournal(t, ctx, pool)
	if before.deliveries != 1 || before.registrations != 1 || before.grants != 1 || before.attempts != 1 || before.audits != 2 ||
		neutralBefore.deliveries != 0 || neutralBefore.registrations != 1 || neutralBefore.grants != 0 || neutralBefore.attempts != 0 ||
		unrelatedBefore.deliveries != 1 || unrelatedBefore.registrations != 1 || unrelatedBefore.grants != 1 || unrelatedBefore.attempts != 0 {
		t.Fatal("native expired signup, neutral collision or unrelated queued custody partitions differ")
	}
	held, err := cleaner.EraseExpiredUncertainSignup(ctx, scope)
	if err != nil || held != (deliverypg.UserAnonymizeExpiredPayloadResult{Held: true}) || read(original) != before ||
		read(neutral) != neutralBefore || read(unrelated) != unrelatedBefore || readSignupDeliveryJournal(t, ctx, pool) != journalBefore {
		t.Fatal("live hold changed genuine expired signup custody or original evidence", err)
	}
	if _, err := pool.Raw().Exec(ctx, `UPDATE identity.users SET legal_hold=false,legal_hold_version=legal_hold_version+1
 WHERE tenant_id=$1 AND user_id=$2`, string(scope.TenantID), string(scope.UserID)); err != nil {
		t.Fatal("release the pending fixture's lawful hold", err)
	}
	queued, err := cleaner.EraseQueuedSignup(ctx, scope)
	if err != nil || queued != (deliverypg.UserAnonymizePayloadResult{}) || read(original) != before {
		t.Fatal("queued signup cleanup cancelled an already submitted original message", err)
	}
	got, err := cleaner.EraseExpiredUncertainSignup(ctx, scope)
	if err != nil || got != (deliverypg.UserAnonymizeExpiredPayloadResult{Erased: 1}) {
		t.Fatal("native registration-bound expiry cleanup did not erase exactly its original effect zero", err)
	}
	var preserved bool
	if err := pool.Raw().QueryRow(ctx, `SELECT d.state='outcome-unknown' AND d.ciphertext IS NULL AND d.envelope_key_id IS NULL
 AND d.payload_erased_at>=d.expires_at AND d.status_version=4
 AND p.generation=1 AND p.attempt_number=1 AND p.next_attempt_at IS NULL AND NOT p.cancel_requested
 AND p.lease_owner IS NULL AND p.lease_until IS NULL AND h.outcome=$3 AND h.completed_at IS NOT NULL
 AND h.completion_digest IS NOT NULL
 FROM identity.delivery_intents d JOIN identity.delivery_processing p USING(deployment,tenant_id,effect_id)
 JOIN identity.delivery_attempt_history h USING(deployment,tenant_id,effect_id,generation)
 WHERE d.tenant_id=$1 AND d.effect_id=$2`, string(scope.TenantID), effect, int16(delivery.StateOutcomeUnknown)).Scan(&preserved); err != nil || !preserved {
		t.Fatal("expired native signup lost original uncertainty, generation or atomic payload/key erasure", err)
	}
	after := read(original)
	if after.history != before.history || after.immutablePayload != before.immutablePayload || after.processing != before.processing ||
		after.immutableProcessing != before.immutableProcessing || after.attemptHistory != before.attemptHistory ||
		after.deliveries != before.deliveries || after.registrations != before.registrations || after.grants != before.grants ||
		after.attempts != before.attempts || after.audits != before.audits+1 || after.payload == before.payload {
		t.Fatal("expired signup cleanup changed original results, bindings, issued grants or provider attempt evidence")
	}
	assertExpiredSignupDeliveryCleanupAudit(t, ctx, pool, scope.TenantID, effect, query.CommandID)
	for range 2 {
		retry, err := cleaner.EraseExpiredUncertainSignup(ctx, scope)
		if err != nil || retry != (deliverypg.UserAnonymizeExpiredPayloadResult{}) || read(original) != after {
			t.Fatal("expired signup cleanup retry changed erased custody or duplicated protected audit", err)
		}
	}
	restarted, err := NewSignupService(pool, shortConfig, keys)
	if err != nil {
		t.Fatal("restart the exact original short-lived signup profile", err)
	}
	for _, retained := range []struct {
		owner   *SignupService
		request password.SignupRequest
		result  password.SignupResult
	}{{restarted, request, original}, {restarted, neutralRequest, neutral}, {service, unrelatedRequest, unrelated}} {
		replayed, err := retained.owner.Signup(ctx, retained.request)
		if err != nil || replayed.Validate() != nil || replayed.Outcome != identity.CommitOutcomeCommitted || !replayed.Replayed ||
			replayed.Recovery != retained.result.Recovery || replayed.VerificationRequired != retained.result.VerificationRequired {
			t.Fatal("expired signup cleanup changed the genuine keyed original acknowledgement", err)
		}
		recovered, err := retained.owner.RecoverSignup(ctx, password.SignupRecoveryRequest{
			Recovery: retained.result.Recovery, Cookie: retained.request.Cookie, Caller: retained.request.Caller,
			Origin: retained.request.Origin, Network: retained.request.Network, Device: retained.request.Device,
		})
		if err != nil || recovered.Validate() != nil || recovered.Outcome != identity.CommitOutcomeCommitted || !recovered.Replayed ||
			recovered.Recovery != retained.result.Recovery || recovered.VerificationRequired != retained.result.VerificationRequired {
			t.Fatal("expired signup cleanup changed genuine password-free original recovery", err)
		}
	}
	if calls != 1 || read(original) != after || read(neutral) != neutralBefore || read(unrelated) != unrelatedBefore ||
		readSignupDeliveryJournal(t, ctx, pool) != journalBefore {
		t.Fatal("expired signup replay or recovery restored payload, resubmitted a provider or changed unrelated custody")
	}
}

func assertExpiredSignupDeliveryCleanupAudit(t *testing.T, ctx context.Context, pool *database.Pool, tenant identity.TenantID, effect string, command identity.CommandID) {
	t.Helper()
	rows, err := pool.Raw().Query(ctx, `SELECT canonical_record FROM audit.records
 WHERE tenant_id=$1 AND subject_id=$2 AND action='identity.delivery.attempt' ORDER BY record_id`, string(tenant), effect)
	if err != nil {
		t.Fatal("read the original signup's protected attempt and erasure audits", err)
	}
	defer rows.Close()
	matched := 0
	for rows.Next() {
		var wire []byte
		if err := rows.Scan(&wire); err != nil {
			t.Fatal("read a protected native signup delivery audit", err)
		}
		record, err := audit.ParseCanonicalJSON(wire, audit.DefaultLimits())
		if err != nil {
			t.Fatal("native signup delivery audit is not canonical", err)
		}
		if record.Actor().ID() != "worker-service" {
			continue
		}
		matched++
		attrs := record.Attributes()
		if record.Actor().Kind() != audit.ActorSystem || record.Outcome() != audit.OutcomeSucceeded || record.Policy().Version != "1" ||
			record.Context().CausationID() != string(command) || !record.Changes().Redacted() || attrs["retention.class"] != "protected" ||
			attrs["identity.profile"] != "identity.security.v1" || attrs["provider.version"] != "1" || attrs["provider.result"] != "" ||
			attrs["command.id"] != string(command) || attrs["aggregate.before_version"] != "3" || attrs["aggregate.after_version"] != "4" {
			t.Fatal("native signup payload erasure audit changed original-command attribution or invented a provider outcome")
		}
	}
	if err := rows.Err(); err != nil || matched != 1 {
		t.Fatal("native signup expiry did not retain exactly one protected local-erasure audit", err)
	}
}
