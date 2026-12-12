//go:build integration

package passwordpostgres

import (
	"context"
	"encoding/binary"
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
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
)

func TestUserAnonymizeSignupDeliveryErasureNative(t *testing.T) {
	testNativeSigninPhaseIntegration(t, "user anonymize signup delivery", testUserAnonymizeSignupDeliveryErasure)
}

func testUserAnonymizeSignupDeliveryErasure(t *testing.T, ctx context.Context, pool *database.Pool, service *SignupService, config SignupConfig, keys *keyring.Provider, fresh func(string, byte) password.SignupRequest) {
	t.Helper()
	request := fresh("erase-signup-delivery@example.test", 'E')
	original, err := service.Signup(ctx, request)
	if err != nil || original.Validate() != nil || original.Outcome != identity.CommitOutcomeCommitted || !original.VerificationRequired {
		t.Fatal("genuine native signup did not commit verification custody", err)
	}
	command := base64Command(t, original.Recovery)
	var subject, effect string
	var aad []byte
	if err := pool.Raw().QueryRow(ctx, `SELECT b.user_id,d.effect_id,d.binding_aad
 FROM identity.registration_bindings b
 JOIN identity.commands j USING(tenant_id,purpose,command_id)
 JOIN identity.delivery_intents d ON (d.tenant_id,d.command_purpose,d.command_id)=(j.tenant_id,j.purpose,j.command_id)
 WHERE b.tenant_id=$1 AND b.command_id=$2 AND j.purpose='identity.password.signup'
 AND j.state='committed' AND d.effect_index=0 AND NOT d.no_op`, string(request.TenantID), command).Scan(&subject, &effect, &aad); err != nil {
		t.Fatal("read the exact genuine registration-to-committed-signup-to-effect-zero relationship", err)
	}
	query, _, _ := original.Recovery.Bindings()
	bound := readSignupDeliveryAAD(t, aad)
	if bound["profile"] != "identity-delivery-payload-anonymous-v1" || bound["user"] != "" ||
		bound["anonymous_flow"] != string(request.PreAuthID) || bound["subject"] != string(request.PreAuthID) ||
		bound["command"] != string(query.CommandID) || bound["tenant"] != string(request.TenantID) ||
		bound["operation"] != "identity.password.signup" || bound["effect"] != effect || bound["effect_index"] != "0" ||
		bound["purpose"] != "identity.email.verification-request" || bound["no_op"] != "false" {
		t.Fatal("native signup did not retain its original anonymous-flow delivery binding")
	}

	// This public suffix adds the actual attempt, policy, keyed and status owners;
	// the native signup fixture already installed delivery admission version 20.
	history, err := (deliverypg.MigrationSource{Base: kernel.MigrationSource{}, Version: 20, WorkerVersion: 23, PolicyVersion: 24, KeyedVersion: 25, StateVersion: 26}).Load(ctx)
	if err != nil {
		t.Fatal("load the selected native delivery state profile", err)
	}
	for _, migration := range history {
		if migration.Version() > 22 {
			if _, err := pool.Raw().Exec(ctx, migration.UpSQL()); err != nil {
				t.Fatal("install the selected native delivery state profile", err)
			}
		}
	}
	prepareSignupDeliveryRetry(t, ctx, pool, config, keys, request, effect)

	neutralRequest := fresh(string(request.Email), 'F')
	neutral, err := service.Signup(ctx, neutralRequest)
	if err != nil || neutral.Validate() != nil || neutral.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("genuine occupied-address signup did not commit neutral history", err)
	}
	unrelatedRequest := fresh("retained-signup-delivery@example.test", 'G')
	unrelated, err := service.Signup(ctx, unrelatedRequest)
	if err != nil || unrelated.Validate() != nil || unrelated.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("genuine unrelated signup did not commit its own delivery", err)
	}

	// Only the pending admission and its lawful hold are fixture-owned. The
	// original registration, ciphertext, grant and retry use their native owners.
	scope, pin := userAnonymizeMaterialPendingFixture(t, ctx, pool, password.CredentialKey{TenantID: request.TenantID, SubjectID: identity.UserID(subject)}, command)
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.user_anonymize_consumers
 (tenant_id,cascade_id,generation,ordinal,consumer_id,contract_version,contract_fingerprint)
 VALUES($1,$2,1,1,'identity/delivery',$3,$4)`, string(scope.TenantID), string(scope.CascadeID), int64(pin.Contract.Version), pin.Contract.Fingerprint[:]); err != nil {
		t.Fatal("select the delivery owner in the fixture's pending admission", err)
	}
	payloadHistory, err := (deliverypg.UserAnonymizePayloadMigrationSource{Version: 504, IndexVersion: 505}).Load(ctx)
	if err != nil {
		t.Fatal("load the optional delivery payload ownership profile", err)
	}
	for _, migration := range payloadHistory {
		if _, err := pool.Raw().Exec(ctx, migration.UpSQL()); err != nil {
			t.Fatal("install the optional delivery payload ownership profile", err)
		}
	}
	outputHistory, err := (kernel.UserAnonymizeSignupOutputMigrationSource{Version: 506, ValidationVersion: 507}).Load(ctx)
	if err != nil {
		t.Fatal("load the native generated-signup-output erasure profile", err)
	}
	for _, migration := range outputHistory {
		if _, err := pool.Raw().Exec(ctx, migration.UpSQL()); err != nil {
			t.Fatal("install the native generated-signup-output erasure profile", err)
		}
	}
	cleaner, err := deliverypg.NewUserAnonymizePayloadCleaner(pool, config.Delivery.Owner, deliverypg.UserAnonymizePayloadConfig{
		MaximumDuration: 2 * time.Second, ConsumerContract: pin.Contract, RetentionPolicyVersion: pin.RetentionPolicyVersion,
		AuditActorID: "worker-service", AuditCorrelationID: "signup-privacy-cleanup", AuditPolicyID: "privacy-policy", AuditPolicyVersion: 1,
	})
	if err != nil {
		t.Fatal("construct cleanup with the genuine signup's retained delivery owner", err)
	}
	read := func(result password.SignupResult) signupDeliveryCustodySnapshot {
		t.Helper()
		return readSignupDeliveryCustody(t, ctx, pool, request.TenantID, base64Command(t, result.Recovery))
	}
	before, neutralBefore, unrelatedBefore := read(original), read(neutral), read(unrelated)
	var neutralAcceptedOnly bool
	if err := pool.Raw().QueryRow(ctx, `SELECT accepted_only AND user_id IS NULL AND identifier_id IS NULL AND credential_id IS NULL
 FROM identity.registration_bindings WHERE tenant_id=$1 AND command_id=$2`, string(request.TenantID), base64Command(t, neutral.Recovery)).Scan(&neutralAcceptedOnly); err != nil {
		t.Fatal("read the genuine collision's retained neutral acceptance without a user binding", err)
	}
	if before.deliveries != 1 || before.registrations != 1 || before.grants != 1 || before.attempts != 1 || before.audits != 2 ||
		neutralBefore.deliveries != 0 || neutralBefore.registrations != 1 || !neutralAcceptedOnly || neutralBefore.grants != 0 || neutralBefore.attempts != 0 || neutralBefore.audits != 0 ||
		unrelatedBefore.deliveries != 1 || unrelatedBefore.registrations != 1 || unrelatedBefore.grants != 1 || unrelatedBefore.attempts != 0 {
		t.Fatalf("signup partitions differ: positive deliveries=%d registrations=%d grants=%d attempts=%d audits=%d; neutral deliveries=%d registrations=%d accepted_only=%t grants=%d attempts=%d audits=%d; unrelated deliveries=%d registrations=%d grants=%d attempts=%d",
			before.deliveries, before.registrations, before.grants, before.attempts, before.audits,
			neutralBefore.deliveries, neutralBefore.registrations, neutralAcceptedOnly, neutralBefore.grants, neutralBefore.attempts, neutralBefore.audits,
			unrelatedBefore.deliveries, unrelatedBefore.registrations, unrelatedBefore.grants, unrelatedBefore.attempts)
	}
	journalBefore := readSignupDeliveryJournal(t, ctx, pool)
	for range 2 {
		got, err := cleaner.EraseQueuedSignup(ctx, scope)
		if err != nil || !got.Held || got.Erased != 0 || got.QueuedRemaining || read(original) != before ||
			read(neutral) != neutralBefore || read(unrelated) != unrelatedBefore || readSignupDeliveryJournal(t, ctx, pool) != journalBefore {
			t.Fatal("a held retry changed retained signup payload, attempt, audit or command history", err)
		}
	}
	if _, err := pool.Raw().Exec(ctx, `UPDATE identity.users SET legal_hold=false,legal_hold_version=legal_hold_version+1
 WHERE tenant_id=$1 AND user_id=$2`, string(scope.TenantID), string(scope.UserID)); err != nil {
		t.Fatal("release the synthetic admission fixture's lawful hold", err)
	}
	outputBefore := readUserAnonymizeSignupOutputSnapshot(t, ctx, pool, scope.TenantID, command)
	if !outputBefore.generated || outputBefore.markerPresent {
		t.Fatal("the native signup no longer has its original generated preparation custody")
	}
	tx, err := pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal("begin native generated output erasure before delivery cleanup", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	output, err := kernel.StageUserAnonymizeSignupOutputErasure(ctx, tx, scope, kernel.UserAnonymizeSignupOutputSelection{Contract: pin.Contract, RetentionPolicyVersion: pin.RetentionPolicyVersion})
	if err != nil || output.Status != kernel.UserAnonymizeSignupOutputStaged {
		t.Fatal("native generated output erasure did not stage before delivery cleanup", err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal("commit native generated output erasure before delivery cleanup", err)
	}
	outputAfter := readUserAnonymizeSignupOutputSnapshot(t, ctx, pool, scope.TenantID, command)
	wantOutput := outputBefore
	wantOutput.generated, wantOutput.outputDigest, wantOutput.markerPresent = false, outputAfter.outputDigest, true
	if outputAfter != wantOutput {
		t.Fatal("native output erasure changed immutable signup custody before delivery cleanup")
	}
	before, journalBefore = read(original), readSignupDeliveryJournal(t, ctx, pool)
	ordinary, err := cleaner.EraseQueued(ctx, scope, 1)
	if err != nil || ordinary != (deliverypg.UserAnonymizePayloadResult{}) || read(original) != before {
		t.Fatal("user-profile cleanup reinterpreted the anonymous signup binding as user ownership", err)
	}
	got, err := cleaner.EraseQueuedSignup(ctx, scope)
	if err != nil || got.Held || got.Erased != 1 || got.QueuedRemaining {
		t.Fatal("registration-bound cleanup did not retire exactly the original signup's queued effect zero", err)
	}
	var retired bool
	if err := pool.Raw().QueryRow(ctx, `SELECT d.state='cancelled' AND d.ciphertext IS NULL AND d.envelope_key_id IS NULL
 AND d.payload_erased_at IS NOT NULL AND d.status_version=4 AND p.cancel_requested AND p.next_attempt_at IS NULL
 AND p.generation=1 AND p.attempt_number=1 AND p.lease_owner IS NULL AND p.lease_until IS NULL
 FROM identity.delivery_intents d JOIN identity.delivery_processing p USING(deployment,tenant_id,effect_id)
 WHERE d.tenant_id=$1 AND d.command_id=$2 AND d.effect_index=0`, string(scope.TenantID), command).Scan(&retired); err != nil || !retired {
		t.Fatal("retirement did not atomically erase payload/key custody and stop the actual original retry generation", err)
	}
	after := read(original)
	if after.history != before.history || after.immutablePayload != before.immutablePayload || after.immutableProcessing != before.immutableProcessing ||
		after.attemptHistory != before.attemptHistory || after.deliveries != before.deliveries || after.registrations != before.registrations ||
		after.grants != before.grants || after.attempts != before.attempts || after.audits != before.audits+1 {
		t.Fatal("signup delivery erasure changed immutable original command, registration, grant, AAD or attempt history")
	}
	assertSignupDeliveryCleanupAudit(t, ctx, pool, effect, query.CommandID)
	for range 2 {
		got, err := cleaner.EraseQueuedSignup(ctx, scope)
		if err != nil || got != (deliverypg.UserAnonymizePayloadResult{}) || read(original) != after {
			t.Fatal("exact cleanup retry changed the retired original effect or duplicated its audit", err)
		}
	}
	restarted, err := NewSignupService(pool, config, keys)
	if err != nil {
		t.Fatal("restart the original native signup composition", err)
	}
	for _, retained := range []struct {
		request password.SignupRequest
		result  password.SignupResult
	}{{request, original}, {neutralRequest, neutral}, {unrelatedRequest, unrelated}} {
		retry, err := restarted.Signup(ctx, retained.request)
		if err != nil || retry.Validate() != nil || retry.Outcome != identity.CommitOutcomeCommitted || !retry.Replayed ||
			retry.Recovery != retained.result.Recovery || retry.VerificationRequired != retained.result.VerificationRequired {
			t.Fatal("native keyed retry lost its original committed signup outcome", err)
		}
		recovery := password.SignupRecoveryRequest{Recovery: retained.result.Recovery, Cookie: retained.request.Cookie, Caller: retained.request.Caller, Origin: retained.request.Origin, Network: retained.request.Network, Device: retained.request.Device}
		recovered, err := restarted.RecoverSignup(ctx, recovery)
		if err != nil || recovered.Validate() != nil || recovered.Outcome != identity.CommitOutcomeCommitted || !recovered.Replayed ||
			recovered.Recovery != retained.result.Recovery || recovered.VerificationRequired != retained.result.VerificationRequired {
			t.Fatal("native password-free recovery lost its original committed signup outcome", err)
		}
	}
	if read(original) != after || read(neutral) != neutralBefore || read(unrelated) != unrelatedBefore || readSignupDeliveryJournal(t, ctx, pool) != journalBefore {
		t.Fatal("cleanup, retry or recovery restored erased payload, changed neutral/unrelated custody, or installed another identity journal")
	}
}

type signupDeliveryRetrySender func(context.Context, delivery.Attempt) (delivery.DeliveryResult, error)

func (send signupDeliveryRetrySender) Send(ctx context.Context, attempt delivery.Attempt) (delivery.DeliveryResult, error) {
	return send(ctx, attempt)
}

func newSignupDeliveryWorkerService(t *testing.T, ctx context.Context, pool *database.Pool, signup SignupConfig, keys *keyring.Provider) *deliverypg.EnqueueService {
	t.Helper()
	crypto, err := envelope.NewService(keys)
	if err != nil {
		t.Fatal(err)
	}
	policy := delivery.DefaultConfig()
	policy.Production, policy.SenderTimeout, policy.SenderConcurrency = true, time.Second, 1
	// These are the retained deployment inputs selected by testNativeSignupKeyInput,
	// not a replacement payload or an application-owned queue implementation.
	config := deliverypg.EnqueueConfig{
		Custody:     deliverypg.ContributorConfig{Deployment: "signup-test", CurrentDigestKeyVersion: 1, RetainedDigestKeys: map[uint32][32]byte{1: {67}}, ActiveEnvelopeKeyID: "input", PreparationTimeout: time.Second, ProviderProfiles: map[uint64]deliverypg.ProviderProfile{1: {Provider: "mail", PolicyVersion: 1}}},
		Coordinator: signup.Coordinator, PolicyID: signup.PolicyID, PolicyVersion: 3, AuditRetentionVersion: 1,
		Timeout: 2 * time.Second, NamespaceKey: [32]byte{71}, Policies: map[uint64]delivery.Config{1: policy}, StateTracking: true,
	}
	queue, err := deliverypg.NewEnqueueService(ctx, pool, config, crypto, signinPublicPolicy{}, []delivery.Template{{ID: signup.Delivery.TemplateID, Version: uint64(signup.Delivery.TemplateVersion), Channel: delivery.ChannelEmail, Locale: "en", Body: "Verify: {{.link}}", ContentType: "text/plain", RequiredVariables: []string{"link"}, VariableSchema: []delivery.VariableSchema{{Name: "link", Kind: "url", Sensitive: true}}, AllowedOrigins: []string{"https://auth.example.test"}, MaxRenderedBytes: 4096}})
	if err != nil {
		t.Fatal("compose the actual retained native delivery worker", err)
	}
	return queue
}

func prepareSignupDeliveryRetry(t *testing.T, ctx context.Context, pool *database.Pool, signup SignupConfig, keys *keyring.Provider, request password.SignupRequest, effect string) {
	t.Helper()
	queue := newSignupDeliveryWorkerService(t, ctx, pool, signup, keys)
	scope := authorization.DecisionContext{PolicyRevision: 3, CorrelationID: "signup-retry-worker", Request: authorization.Request{Tenant: authorization.TenantID(request.TenantID), Action: "identity.delivery.process", Subject: authorization.Subject{ID: "worker-service", Kind: authorization.SubjectServiceAccount}, Resource: authorization.Resource{Type: "identity.delivery-worker", ID: "signup-worker"}}}
	calls := 0
	worker, err := queue.NewWorker(deliverypg.WorkerConfig{Scope: scope, ProviderConfigVersion: 1}, signupDeliveryRetrySender(func(_ context.Context, attempt delivery.Attempt) (delivery.DeliveryResult, error) {
		calls++
		if string(attempt.IntentID) != effect || attempt.IdempotencyKey != effect || attempt.Generation != 1 ||
			attempt.TenantID != delivery.TenantID(request.TenantID) || attempt.Recipient != string(request.Email) ||
			!strings.HasPrefix(attempt.Body, "Verify: "+signup.Delivery.Endpoint+"?") {
			t.Error("real delivery worker did not authenticate and open the original signup's verification payload")
		}
		return delivery.DeliveryResult{State: delivery.StateTransientFailure, ObservedAt: time.Now().UTC(), RetryAfter: time.Minute}, nil
	}))
	if err != nil {
		t.Fatal("construct the native signup delivery retry worker", err)
	}
	result, err := worker.ProcessOne(ctx)
	if err != nil || !result.Claimed || string(result.IntentID) != effect || result.Completion.Commit != delivery.CommitCommitted || result.Completion.State != delivery.StateRetryWait || calls != 1 {
		t.Fatal("native delivery did not retain the actual first-attempt retry outcome", err)
	}
	var retained bool
	if err := pool.Raw().QueryRow(ctx, `SELECT d.state='retry-wait' AND d.status_version=3
 AND d.ciphertext IS NOT NULL AND d.envelope_key_id IS NOT NULL AND d.payload_erased_at IS NULL
 AND p.generation=1 AND p.attempt_number=1 AND p.next_attempt_at>clock_timestamp() AND NOT p.cancel_requested
 AND p.lease_owner IS NULL AND p.lease_until IS NULL AND h.outcome=$3 AND h.completed_at IS NOT NULL
 AND h.completion_digest IS NOT NULL
 FROM identity.delivery_intents d JOIN identity.delivery_processing p USING(deployment,tenant_id,effect_id)
 JOIN identity.delivery_attempt_history h USING(deployment,tenant_id,effect_id,generation)
 WHERE d.tenant_id=$1 AND d.effect_id=$2`, string(request.TenantID), effect, int16(delivery.StateRetryWait)).Scan(&retained); err != nil || !retained {
		t.Fatal("actual original payload, retry schedule and completed attempt custody were not retained", err)
	}
}

func readSignupDeliveryAAD(t *testing.T, wire []byte) map[string]string {
	t.Helper()
	fields := make(map[string]string, 29)
	read := func() string {
		t.Helper()
		if len(wire) < 4 {
			t.Fatal("genuine signup AAD has incomplete framing")
		}
		size := binary.BigEndian.Uint32(wire[:4])
		wire = wire[4:]
		if uint64(size) > uint64(len(wire)) {
			t.Fatal("genuine signup AAD has an incomplete field")
		}
		value := string(wire[:int(size)])
		wire = wire[int(size):]
		return value
	}
	for len(wire) != 0 {
		key := read()
		fields[key] = read()
	}
	return fields
}

type signupDeliveryCustodySnapshot struct {
	history, payload, immutablePayload, processing, immutableProcessing, attemptHistory, auditsDigest string
	deliveries, registrations, grants, attempts, audits                                               int
}

func readSignupDeliveryCustody(t *testing.T, ctx context.Context, pool *database.Pool, tenant identity.TenantID, command []byte) signupDeliveryCustodySnapshot {
	t.Helper()
	var out signupDeliveryCustodySnapshot
	if err := pool.Raw().QueryRow(ctx, `SELECT
 md5(to_jsonb(j)::text ||
 COALESCE((SELECT jsonb_agg(to_jsonb(r))::text FROM identity.request_key_mappings r WHERE r.tenant_id=$1 AND r.command_id=$2),'') ||
 COALESCE((SELECT jsonb_agg(to_jsonb(b))::text FROM identity.registration_bindings b WHERE b.tenant_id=$1 AND b.command_id=$2),'') ||
 COALESCE((SELECT jsonb_agg(to_jsonb(c) ORDER BY c.capability_id)::text FROM capability_identity_one_use c WHERE c.origin_command_id=rtrim(translate(encode($2::bytea,'base64'),'+/','-_'),'=')),'') ||
 COALESCE((SELECT jsonb_agg(to_jsonb(a))::text FROM audit.identity_command_bindings a WHERE a.tenant_id=$1 AND a.command_id=$2),'') ||
 COALESCE((SELECT jsonb_agg(to_jsonb(e))::text FROM public.identity_outbox_bindings e WHERE e.tenant_id=$1 AND e.command_id=$2),'')),
 COALESCE((SELECT md5(jsonb_agg(to_jsonb(d) ORDER BY d.effect_index)::text) FROM identity.delivery_intents d WHERE d.tenant_id=$1 AND d.command_id=$2),''),
 COALESCE((SELECT md5(jsonb_agg(to_jsonb(d)-ARRAY['state','status_version','ciphertext','envelope_key_id','payload_erased_at'] ORDER BY d.effect_index)::text) FROM identity.delivery_intents d WHERE d.tenant_id=$1 AND d.command_id=$2),''),
 COALESCE((SELECT md5(jsonb_agg(to_jsonb(p) ORDER BY p.effect_id)::text) FROM identity.delivery_processing p JOIN identity.delivery_intents d USING(deployment,tenant_id,effect_id) WHERE d.tenant_id=$1 AND d.command_id=$2),''),
 COALESCE((SELECT md5(jsonb_agg(to_jsonb(p)-ARRAY['cancel_requested','next_attempt_at'] ORDER BY p.effect_id)::text) FROM identity.delivery_processing p JOIN identity.delivery_intents d USING(deployment,tenant_id,effect_id) WHERE d.tenant_id=$1 AND d.command_id=$2),''),
 COALESCE((SELECT md5(jsonb_agg(to_jsonb(h) ORDER BY h.effect_id,h.generation)::text) FROM identity.delivery_attempt_history h JOIN identity.delivery_intents d USING(deployment,tenant_id,effect_id) WHERE d.tenant_id=$1 AND d.command_id=$2),''),
 COALESCE((SELECT md5(jsonb_agg(to_jsonb(a) ORDER BY a.record_id)::text) FROM audit.records a WHERE a.tenant_id=$1 AND a.subject_id IN(SELECT effect_id FROM identity.delivery_intents WHERE tenant_id=$1 AND command_id=$2)),''),
 (SELECT count(*) FROM identity.delivery_intents WHERE tenant_id=$1 AND command_id=$2),
 (SELECT count(*) FROM identity.registration_bindings WHERE tenant_id=$1 AND command_id=$2),
 (SELECT count(*) FROM capability_identity_one_use WHERE origin_command_id=rtrim(translate(encode($2::bytea,'base64'),'+/','-_'),'=')),
 (SELECT count(*) FROM identity.delivery_attempt_history h JOIN identity.delivery_intents d USING(deployment,tenant_id,effect_id) WHERE d.tenant_id=$1 AND d.command_id=$2),
 (SELECT count(*) FROM audit.records a WHERE a.tenant_id=$1 AND a.subject_id IN(SELECT effect_id FROM identity.delivery_intents WHERE tenant_id=$1 AND command_id=$2))
 FROM identity.commands j WHERE j.tenant_id=$1 AND j.command_id=$2`, string(tenant), command).Scan(
		&out.history, &out.payload, &out.immutablePayload, &out.processing, &out.immutableProcessing, &out.attemptHistory, &out.auditsDigest,
		&out.deliveries, &out.registrations, &out.grants, &out.attempts, &out.audits); err != nil {
		t.Fatal("read opaque original signup delivery, attempt, audit and immutable custody", err)
	}
	return out
}

func readSignupDeliveryJournal(t *testing.T, ctx context.Context, pool *database.Pool) string {
	t.Helper()
	var digest string
	if err := pool.Raw().QueryRow(ctx, `SELECT md5(
 COALESCE((SELECT jsonb_agg(to_jsonb(j) ORDER BY j.tenant_id,j.purpose,j.command_id)::text FROM identity.commands j),'') ||
 COALESCE((SELECT jsonb_agg(to_jsonb(c) ORDER BY c.command_id)::text FROM identity.identity_command_id_claims c),''))`).Scan(&digest); err != nil {
		t.Fatal("read the complete original identity command journal without payload disclosure", err)
	}
	return digest
}

func assertSignupDeliveryCleanupAudit(t *testing.T, ctx context.Context, pool *database.Pool, effect string, command identity.CommandID) {
	t.Helper()
	var wire []byte
	var count int
	if err := pool.Raw().QueryRow(ctx, `SELECT count(*) FROM audit.records WHERE action='identity.delivery.cancel' AND subject_id=$1`, effect).Scan(&count); err != nil || count != 1 {
		t.Fatal("original signup retirement did not persist exactly one protected cancel audit", err)
	}
	if err := pool.Raw().QueryRow(ctx, `SELECT canonical_record FROM audit.records WHERE action='identity.delivery.cancel' AND subject_id=$1`, effect).Scan(&wire); err != nil {
		t.Fatal("read original signup retirement audit", err)
	}
	record, err := audit.ParseCanonicalJSON(wire, audit.DefaultLimits())
	if err != nil {
		t.Fatal("retirement audit is not canonical", err)
	}
	attrs := record.Attributes()
	if record.Actor().Kind() != audit.ActorSystem || record.Actor().ID() != "worker-service" || record.Outcome() != audit.OutcomeSucceeded ||
		record.Policy().Version != "1" || record.Context().CausationID() != string(command) || !record.Changes().Redacted() ||
		attrs["retention.class"] != "protected" || attrs["identity.profile"] != "identity.security.v1" || attrs["provider.version"] != "1" ||
		attrs["command.id"] != string(command) || attrs["aggregate.before_version"] != "3" || attrs["aggregate.after_version"] != "4" {
		t.Fatal("retirement audit lost original-command attribution or database-owned status versions")
	}
}
