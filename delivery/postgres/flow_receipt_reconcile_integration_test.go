//go:build integration

package postgres

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strconv"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/delivery"
	identitypostgres "github.com/faustbrian/go-identity/postgres"
	"github.com/jackc/pgx/v5/pgxpool"
)

// flowDelivery is one attempted flow-bound effect.
type flowDelivery struct {
	flow       string
	intent     delivery.IntentID
	generation uint32
	worker     *attemptStore
}

// seedFlowDelivery freezes one flow-bound effect through the service's own
// custody preparation and the same persistence the kernel delivery plan uses
// (anonymous OTP sends have no public enqueue), then claims it with the real
// worker so the effect is attempted.
func seedFlowDelivery(t *testing.T, ctx context.Context, pool *pgxpool.Pool, service *EnqueueService, b identity.CommandBinding, input IntentInput) flowDelivery {
	t.Helper()
	flow, err := identity.NewSubjectID()
	if err != nil {
		t.Fatal(err)
	}
	fb := b
	fb.CommandID, err = identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	fb.UserID, fb.AnonymousFlowID, fb.OperationID, fb.RecordID = "", string(flow), "identity.otp.send", ""
	input.SubjectID = string(flow)
	custody := service.executor.custody
	prepared, err := custody.Prepare(ctx, fb, []IntentInput{input})
	if err != nil {
		t.Fatal("flow custody preparation", err)
	}
	intents, err := custody.store.prepare(fb, prepared.state.plan, prepared.state.envelopes)
	if err != nil || len(intents) != 1 {
		t.Fatal("flow intent preparation", err)
	}
	seedIntentCommand(t, ctx, pool, intents[0])
	tx := beginIntentTestTransaction(t, ctx, pool)
	if err := persistInTestTransaction(ctx, custody.store, intents, tx); err != nil {
		t.Fatal("flow intent persistence", err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	out := flowDelivery{flow: string(flow), intent: delivery.IntentID(intents[0].binding.Intent.EffectID)}
	out.worker, err = service.policies.worker(input.ProviderConfigVersion, custody.store.codec)
	if err != nil {
		t.Fatal(err)
	}
	// Earlier subtests may leave other effects queued for this tenant.
	for range 16 {
		claim, err := out.worker.Claim(ctx, delivery.ClaimRequest{TenantID: delivery.TenantID(b.TenantID), WorkerID: "flow-worker"})
		if err != nil || !claim.Claimed {
			t.Fatal("flow claim", err)
		}
		if claim.Attempt.IntentID == out.intent {
			out.generation = claim.Attempt.Generation
			return out
		}
	}
	t.Fatal("flow effect never claimed")
	return out
}

func flowStatusVersion(t *testing.T, ctx context.Context, pool *pgxpool.Pool, intent delivery.IntentID) uint64 {
	t.Helper()
	var text string
	if err := pool.QueryRow(ctx, `SELECT status_version::text FROM identity.delivery_intents WHERE effect_id=$1`, string(intent)).Scan(&text); err != nil {
		t.Fatal(err)
	}
	v, err := strconv.ParseUint(text, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

// flowBinding is a flow-bound provider command over the effect.
func flowBinding(t *testing.T, b identity.CommandBinding, f flowDelivery, op identity.FeatureOperation, actor identity.ActorID) (identity.CommandBinding, authorization.DecisionContext) {
	t.Helper()
	id, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	out := identity.CommandBinding{CommandID: id, TenantID: b.TenantID, AnonymousFlowID: f.flow, ActorID: actor, ActorKind: authorization.SubjectServiceAccount,
		OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: op.SchemaVersion, RecordID: string(f.intent), PolicyID: b.PolicyID, PolicyVersion: b.PolicyVersion, CorrelationID: b.CorrelationID}
	scope := authorization.DecisionContext{PolicyRevision: 1, CorrelationID: b.CorrelationID, Request: authorization.Request{Tenant: authorization.TenantID(b.TenantID), Action: authorization.Action(op.OperationID),
		Subject:  authorization.Subject{ID: authorization.SubjectID(actor), Kind: authorization.SubjectServiceAccount},
		Resource: authorization.Resource{Type: "identity.anonymous-flow", ID: authorization.ResourceID(f.flow)}}}
	return out, scope
}

// expireCommand abandons a live reservation, as after a crashed caller.
func expireCommand(t *testing.T, ctx context.Context, pool *pgxpool.Pool, id identity.CommandID) {
	t.Helper()
	raw, _ := base64.RawURLEncoding.DecodeString(string(id))
	tag, err := pool.Exec(ctx, `UPDATE identity.commands SET lease_until=clock_timestamp()-interval '1 second' WHERE command_id=$1 AND state='pending'`, raw)
	if err != nil || tag.RowsAffected() != 1 {
		t.Fatal("expire pending command", err)
	}
}

func testFlowReceipt(t *testing.T, ctx context.Context, pool *pgxpool.Pool, service *EnqueueService, b identity.CommandBinding, input IntentInput, permit *bool) {
	t.Helper()
	*permit = true
	f := seedFlowDelivery(t, ctx, pool, service, b, input)
	version := flowStatusVersion(t, ctx, pool, f.intent)
	rb, scope := flowBinding(t, b, f, ReceiptFlowOperation(), "provider-actor")
	observed := time.Now().UTC().Truncate(time.Microsecond)
	body, _ := json.Marshal(map[string]any{"tenant_id": string(b.TenantID), "provider": "test-provider", "event_id": "synthetic-flow-event", "intent_id": string(f.intent), "generation": f.generation, "status": uint8(delivery.StateDelivered), "observed_at": observed.Format(time.RFC3339Nano)})
	sign := func() SignedReceiptCallback {
		q := SignedReceiptCallback{TenantID: delivery.TenantID(b.TenantID), Provider: "test-provider", ProviderConfigVersion: input.ProviderConfigVersion, KeyID: "callback-key", SignedAt: time.Now().UTC(), Body: body}
		q.Signature = receiptAuthOracle(t, "test", [32]byte{9}, receiptSignedInput{Tenant: string(q.TenantID), Provider: q.Provider, Version: q.ProviderConfigVersion, KeyID: q.KeyID, SignedAt: q.SignedAt, Body: q.Body})
		return q
	}
	request := ReceiptCommandRequest{Binding: rb, ActorScope: scope, ExpectedStatusVersion: version, Callback: sign()}
	// A user-bound command naming the flow's text never selects the effect.
	collision := request
	collision.Binding.AnonymousFlowID, collision.Binding.UserID = "", identity.UserID(f.flow)
	op := ReceiptOperation()
	collision.Binding.SchemaID, collision.Binding.SchemaVersion = op.SchemaID, op.SchemaVersion
	collision.ActorScope = scope.Clone()
	collision.ActorScope.Request.Resource.Type = "identity.user"
	if got, err := service.RecordReceipt(ctx, collision); !errors.Is(err, delivery.ErrNotFound) || got != (delivery.ReceiptRecordResult{}) {
		t.Fatal("user-bound receipt selected the flow effect", err)
	}
	// Scope must name the binding's own kind.
	wrongScope := request
	wrongScope.ActorScope = scope.Clone()
	wrongScope.ActorScope.Request.Resource.Type = "identity.user"
	if got, err := service.RecordReceipt(ctx, wrongScope); !errors.Is(err, delivery.ErrForbidden) || got != (delivery.ReceiptRecordResult{}) {
		t.Fatal("flow receipt accepted a user scope", err)
	}
	collision.ActorScope.Request.Resource.Type = "identity.anonymous-flow"
	if got, err := service.RecordReceipt(ctx, collision); !errors.Is(err, delivery.ErrForbidden) || got != (delivery.ReceiptRecordResult{}) {
		t.Fatal("user receipt accepted a flow scope", err)
	}
	want := delivery.ReceiptRecordResult{Advanced: true, State: delivery.StateDelivered}
	if got, err := service.RecordReceipt(ctx, request); err != nil || got != want {
		t.Fatal("flow receipt", err, got)
	}
	var state, statusVersion, subject, purpose string
	var advanced bool
	if err := pool.QueryRow(ctx, `SELECT i.state,i.status_version::text,c.subject_id,c.command_purpose,c.advanced FROM identity.delivery_intents i JOIN identity.delivery_receipt_commands c USING(deployment,tenant_id,effect_id) WHERE i.effect_id=$1`, string(f.intent)).Scan(&state, &statusVersion, &subject, &purpose, &advanced); err != nil ||
		state != "confirmed" || statusVersion != strconv.FormatUint(version+1, 10) || subject != f.flow || purpose != rb.OperationID || !advanced {
		t.Fatal("flow receipt did not advance the effect and record its command", err, state, statusVersion, subject == f.flow, purpose, advanced)
	}
	request.Callback = sign()
	if got, err := service.RecordReceipt(ctx, request); err != nil || got != want {
		t.Fatal("flow receipt replay", err, got)
	}
	// An abandoned flow reservation settles through RecoverParticipant: the
	// retry's takeover classifies it not committed (a foreign-kind refusal
	// would leave it unknown) and runs the command once, deduplicating the
	// already recorded event.
	pending := request
	pending.Binding.CommandID, _ = identity.NewCommandID()
	pending.ExpectedStatusVersion = version + 1
	pending.Callback = sign()
	q, _, err := service.receipts.authenticate(ctx, pending.Callback)
	if err != nil {
		t.Fatal(err)
	}
	command, err := newReceiptCommand(pending.Binding, q, pending.ExpectedStatusVersion, service.receipts.native.store)
	if err != nil {
		t.Fatal(err)
	}
	e := service.receipts
	digest, err := deliveryFeatureAuditDigest(pending.Binding, ReceiptFlowOperation())
	if err != nil {
		t.Fatal(err)
	}
	plan, err := e.coordinator.PrepareCommandPlan(pending.Binding, command, identitypostgres.CommandPlan{Contributors: e.registry.Descriptors(), SubjectType: "delivery_intent", Feature: &identitypostgres.FeatureRegistration{Contributor: e.native.Descriptor(), Operation: ReceiptFlowOperation()}, Audits: []identitypostgres.AuditPlan{{EventType: pending.Binding.OperationID, SchemaVersion: 1, BindingDigest: digest, RetentionClass: "protected", RetentionPolicyVersion: service.executor.retentionVersion, RequiredRecordCount: 1, MaxRecordBytes: 16384, MaxAggregateBytes: 16384, Required: true}}, Lifecycle: &identitypostgres.LifecyclePlan{EventType: "delivery.receipt-recorded.v1", BeforeVersion: pending.ExpectedStatusVersion, AfterVersion: pending.ExpectedStatusVersion + 1}})
	if err != nil {
		t.Fatal(err)
	}
	if reservation, _, err := e.coordinator.ReserveCommand(ctx, pending.Binding, command, plan); err != nil || reservation == (identitypostgres.Reservation{}) {
		t.Fatal("pending flow receipt reservation", err)
	}
	if _, err := service.RecordReceipt(ctx, pending); !errors.Is(err, delivery.ErrOutcomeUnknown) {
		t.Fatal("live flow reservation not observed as pending", err)
	}
	expireCommand(t, ctx, pool, pending.Binding.CommandID)
	if got, err := service.RecordReceipt(ctx, pending); err != nil || got != (delivery.ReceiptRecordResult{Deduplicated: true, State: delivery.StateDelivered}) {
		t.Fatal("abandoned flow receipt was not recovered", err, got)
	}
	if got, err := service.RecordReceipt(ctx, pending); err != nil || got != (delivery.ReceiptRecordResult{Deduplicated: true, State: delivery.StateDelivered}) || flowStatusVersion(t, ctx, pool, f.intent) != version+2 {
		t.Fatal("recovered flow receipt replay changed", err, got)
	}
}

func testFlowReconciliation(t *testing.T, ctx context.Context, pool *pgxpool.Pool, service *EnqueueService, b identity.CommandBinding, input IntentInput, querier *publicReconciliationQuerier, permit *bool) {
	t.Helper()
	*permit = true
	f := seedFlowDelivery(t, ctx, pool, service, b, input)
	if _, err := f.worker.Complete(ctx, delivery.CompleteRequest{TenantID: delivery.TenantID(b.TenantID), IntentID: f.intent, Generation: f.generation, WorkerID: "flow-worker", Invoked: true, Result: delivery.DeliveryResult{State: delivery.StateOutcomeUnknown, ObservedAt: time.Now().UTC()}}); err != nil {
		t.Fatal(err)
	}
	version := flowStatusVersion(t, ctx, pool, f.intent)
	rb, scope := flowBinding(t, b, f, ReconcileFlowOperation(), "query-service")
	request := ReconcileCommandRequest{Binding: rb, ActorScope: scope, ExpectedStatusVersion: version, Generation: f.generation}
	cursor := "synthetic-private-flow-cursor"
	calls := 0
	querier.call = func(_ context.Context, q delivery.OutcomeQuery) (delivery.OutcomeObservation, error) {
		calls++
		if q.ProviderIdempotencyKey != string(f.intent) || q.Generation != f.generation || q.Checkpoint != "" {
			t.Error("flow query lost its original key, generation or cursor")
		}
		return delivery.OutcomeObservation{State: delivery.StateOutcomeUnknown, ObservedAt: time.Now().UTC().Truncate(time.Microsecond), Checkpoint: cursor}, nil
	}
	wrongScope := request
	wrongScope.ActorScope = scope.Clone()
	wrongScope.ActorScope.Request.Resource.Type = "identity.user"
	if _, err := service.Reconcile(ctx, wrongScope); !errors.Is(err, delivery.ErrForbidden) || calls != 0 {
		t.Fatal("flow reconcile accepted a user scope", err)
	}
	userBound := request
	userOp := ReconcileOperation()
	userBound.Binding.AnonymousFlowID, userBound.Binding.UserID = "", identity.UserID(f.flow)
	userBound.Binding.SchemaID, userBound.Binding.SchemaVersion = userOp.SchemaID, userOp.SchemaVersion
	if _, err := service.Reconcile(ctx, userBound); !errors.Is(err, delivery.ErrForbidden) || calls != 0 {
		t.Fatal("user reconcile accepted a flow scope", err)
	}
	initial, err := service.Reconcile(ctx, request)
	if err != nil || initial.State != delivery.StateOutcomeUnknown || initial.Checkpoint == "" || calls != 1 {
		t.Fatal("flow reconcile", err, initial)
	}
	var wire []byte
	var step int64
	var latest []byte
	if err := pool.QueryRow(ctx, `SELECT ciphertext FROM identity.delivery_reconciliation_cursors WHERE effect_id=$1`, string(f.intent)).Scan(&wire); err != nil || bytes.Contains(wire, []byte(cursor)) {
		t.Fatal("flow cursor absent or plaintext", err)
	}
	if err := pool.QueryRow(ctx, `SELECT step,after_digest FROM identity.delivery_reconciliation_checkpoints WHERE effect_id=$1 ORDER BY step DESC LIMIT 1`, string(f.intent)).Scan(&step, &latest); err != nil || step != 1 || flowStatusVersion(t, ctx, pool, f.intent) != version+1 {
		t.Fatal("flow reconcile wrote no checkpoint", err)
	}
	if replay, err := service.Reconcile(ctx, request); err != nil || replay != initial || calls != 1 {
		t.Fatal("flow reconcile replay", err)
	}
	// An abandoned flow query reservation: pending stays pending, and once
	// expired RecoverParticipant settles it as not committed.
	pending := request
	pending.Binding.CommandID, _ = identity.NewCommandID()
	pending.ExpectedStatusVersion, pending.ExpectedStep, pending.Checkpoint = version+1, 1, initial.Checkpoint
	observedAt := time.Now().UTC().Truncate(time.Microsecond)
	progress := reconciliationCursorScope{Deployment: "test", Tenant: string(b.TenantID), Subject: f.flow, Effect: string(f.intent), Provider: "test-provider", ProviderVersion: 1, Generation: f.generation, Step: 1}
	before := reconciliationCursorDigest(service.keyed.key, progress, cursor)
	prepared := reconciliationPrepared{request: reconciliationRequestDigest(service.keyed, pending, 1), query: [32]byte{1}, providerVersion: 1, state: delivery.StateOutcomeUnknown, observed: observedAt}
	observation := delivery.ReceiptRecordRequest{TenantID: delivery.TenantID(b.TenantID), IntentID: f.intent, Provider: "test-provider", ProviderEventID: "synthetic-flow-pending", Generation: f.generation, Status: delivery.StateOutcomeUnknown, ObservedAt: observedAt, IdempotencyKey: string(pending.Binding.CommandID)}
	command, err := newReconciliationQueryCommand(pending.Binding, observation, pending.ExpectedStatusVersion, 1, before, [32]byte{}, service.reconciliation.native.store, prepared)
	if err != nil {
		t.Fatal(err)
	}
	coordinator, registry, native, err := service.reconciliation.build(&prepared)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := reconciliationQueryPlan(coordinator, registry, native, 1, pending.Binding, command, pending.ExpectedStatusVersion)
	if err != nil {
		t.Fatal(err)
	}
	if reservation, _, err := coordinator.ReserveCommand(ctx, pending.Binding, command, plan); err != nil || reservation == (identitypostgres.Reservation{}) {
		t.Fatal("pending flow query reservation", err)
	}
	q := identity.RecoveryQuery{CommandID: pending.Binding.CommandID, TenantID: rb.TenantID, AnonymousFlowID: rb.AnonymousFlowID, ActorID: rb.ActorID, ActorKind: rb.ActorKind, OperationID: rb.OperationID, RecordID: rb.RecordID}
	if record, err := service.RecoverReconciliation(ctx, q, scope); err != nil || record.Outcome != identity.CommitOutcomeInProgress || calls != 1 {
		t.Fatal("live flow recovery replaced the reservation", err, record.Outcome)
	}
	expireCommand(t, ctx, pool, pending.Binding.CommandID)
	if record, err := service.RecoverReconciliation(ctx, q, scope); !errors.Is(err, delivery.ErrUnavailable) || record.Outcome != identity.CommitOutcomeNotCommitted || calls != 1 {
		t.Fatal("abandoned flow recovery lost unanimous noncommit", err, record.Outcome)
	}
	// A transient failure never takes the user-bound notification retry for a
	// flow effect: it is refused as a conflict, writing nothing.
	transient := delivery.ReceiptRecordRequest{TenantID: delivery.TenantID(b.TenantID), IntentID: f.intent, Provider: "test-provider", ProviderEventID: "synthetic-flow-transient", Generation: f.generation, Status: delivery.StateTransientFailure, ObservedAt: time.Now().UTC().Truncate(time.Microsecond), IdempotencyKey: "synthetic-flow-transient-key"}
	store := service.reconciliation.native.store
	event, evidence := store.digests(transient)
	tx := beginIntentTestTransaction(t, ctx, pool)
	defer tx.Rollback(context.Background())
	if _, err := store.reconcileEvidenceIn(ctx, receiptTestSQL(tx), transient, deliveryTarget{subject: f.flow, flow: true}, step, [32]byte(latest), [32]byte{}, event, evidence, &reconciliationRetryEvidence{}); !errors.Is(err, delivery.ErrConflict) {
		t.Fatal("flow transient failure took the notification retry", err)
	}
}
