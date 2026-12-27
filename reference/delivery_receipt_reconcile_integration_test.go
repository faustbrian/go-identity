//go:build integration

package reference_test

import (
	"cmp"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"slices"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/delivery"
	deliverypg "github.com/faustbrian/go-identity/delivery/postgres"
	"github.com/faustbrian/go-identity/reference"
)

const (
	referenceReceiptActor    = "receipt-service"
	referenceReceiptKeyID    = "receipt-key"
	referenceReceiptProvider = "test-sender"
)

var referenceReceiptKey = [32]byte{0x41}

// referenceDeliveryReceiptPolicy allows only the configured provider service
// account to record receipts; every other decision falls through.
type referenceDeliveryReceiptPolicy struct {
	base     authorization.Service
	permit   *bool
	resource authorization.ResourceType
	calls    *atomic.Int64
}

func (p referenceDeliveryReceiptPolicy) Decide(ctx context.Context, c authorization.DecisionContext) (authorization.Decision, error) {
	if err := ctx.Err(); err != nil {
		return authorization.Decision{}, err
	}
	r := c.Request
	if r.Action == authorization.Action(deliverypg.ReceiptOperation().OperationID) {
		p.calls.Add(1)
		allowed := *p.permit && string(r.Tenant) == otpTenant && c.PolicyRevision == 9 && r.Subject.Kind == authorization.SubjectServiceAccount && r.Subject.ID == referenceReceiptActor &&
			r.Resource.Type == p.resource
		if allowed {
			return authorization.Decision{Outcome: authorization.Allow, Revision: 9}, nil
		}
		return authorization.Decision{Outcome: authorization.Deny, Revision: 9}, nil
	}
	return p.base.Decide(ctx, c)
}

func TestReferencePostgresDeliveryReceiptRecord(t *testing.T) {
	receipt := &referenceDeliveryReceiptProof{permit: new(bool)}
	fixture := &referenceEmailOTPSendDeliveryFixture{receipt: receipt}
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, emailSignin: "browser", emailOTPSendDelivery: fixture,
	})
	if !fixture.configured || !fixture.proved || !receipt.proved {
		t.Fatal("delivered OTP did not reach the Reference receipt proof")
	}
}

// The user-bound proof: the phone password reset delivers to a known user,
// so its receipt binds UserID under identity.user.
func TestReferencePostgresPhoneResetDeliveryReceipt(t *testing.T) {
	receipt := &referenceDeliveryReceiptProof{permit: new(bool), user: true}
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, phoneEnrollment: true, phonePassword: true, phoneTOTP: true, phoneTOTPOnly: true, phonePasswordReset: true, mfaEnrollment: true, deliveryReceipt: receipt}, true)
	if !receipt.proved {
		t.Fatal("phone reset delivery did not reach the user-bound receipt proof")
	}
}

// referenceDeliveryReceiptProof records a signed provider receipt for the
// journey's flow-bound email OTP delivery (its subject is the anonymous
// sign-in flow, not a user), through the graph's
// RecordDeliveryReceipt port and the real native owner.
type referenceDeliveryReceiptProof struct {
	permit *bool
	proved bool
	calls  atomic.Int64
	// user selects a user-bound delivery (identity.user scope) instead of a
	// flow-bound one (identity.anonymous-flow scope).
	user bool
}

func (p *referenceDeliveryReceiptProof) resource() authorization.ResourceType {
	if p.user {
		return "identity.user"
	}
	return "identity.anonymous-flow"
}

func (p *referenceDeliveryReceiptProof) configure(c *reference.StoreConfiguration) {
	now := time.Now().UTC()
	c.Delivery.Enqueue.ReceiptTracking = true
	// One key profile per configured provider profile, so a receipt can name
	// whichever provider delivered the selected effect.
	receipts := &deliverypg.ReceiptAuthenticationConfig{}
	for version, profile := range c.Delivery.Enqueue.Custody.ProviderProfiles {
		receipts.Profiles = append(receipts.Profiles, deliverypg.ReceiptKeyProfile{
			TenantID: otpTenant, Provider: profile.Provider, ProviderConfigVersion: version, ActorID: referenceReceiptActor,
			KeyID: referenceReceiptKeyID, Key: referenceReceiptKey, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		})
	}
	slices.SortFunc(receipts.Profiles, func(a, b deliverypg.ReceiptKeyProfile) int {
		return cmp.Compare(a.ProviderConfigVersion, b.ProviderConfigVersion)
	})
	c.Delivery.Enqueue.Receipts = receipts
	*p.permit = true
}

func (p *referenceDeliveryReceiptProof) authorize(base authorization.Service) authorization.Service {
	return referenceDeliveryReceiptPolicy{base: base, permit: p.permit, resource: p.resource(), calls: &p.calls}
}

// Independent v1 wire signer from the delivery/postgres README: HMAC-SHA256 over
// the domain, the length-prefixed JSON scope array and the length-prefixed body.
func referenceSignReceipt(t *testing.T, q deliverypg.SignedReceiptCallback) deliverypg.SignedReceiptCallback {
	t.Helper()
	scope, err := json.Marshal([]string{"deployment", string(q.TenantID), q.Provider, strconv.FormatUint(q.ProviderConfigVersion, 10), q.KeyID, q.SignedAt.Format(time.RFC3339Nano)})
	if err != nil {
		t.Fatal(err)
	}
	mac := hmac.New(sha256.New, referenceReceiptKey[:])
	mac.Write([]byte("identity-delivery-receipt-hmac-sha256-v1"))
	var size [8]byte
	binary.BigEndian.PutUint64(size[:], uint64(len(scope)))
	mac.Write(size[:])
	mac.Write(scope)
	binary.BigEndian.PutUint64(size[:], uint64(len(q.Body)))
	mac.Write(size[:])
	mac.Write(q.Body)
	copy(q.Signature[:], mac.Sum(nil))
	return q
}

// settle records one authentic delivered receipt for the exact flow-bound
// submitted intent, as its provider would, so the delivery confirms and
// erases the payload through the native owner.
func (p *referenceDeliveryReceiptProof) settle(t *testing.T, ctx context.Context, stores liveStores, features reference.FeatureSet, intent string) {
	t.Helper()
	var subject, statusVersion, provider, providerVersion string
	var generation int64
	if err := stores.pool.Raw().QueryRow(ctx, `SELECT d.subject_id,d.status_version::text,h.generation,d.provider,d.provider_version::text
 FROM identity.delivery_intents d JOIN identity.delivery_attempt_history h USING(deployment,tenant_id,effect_id)
 WHERE d.tenant_id=$1 AND d.effect_id=$2 AND d.state='submitted' ORDER BY h.started_at DESC LIMIT 1`, otpTenant, intent).Scan(&subject, &statusVersion, &generation, &provider, &providerVersion); err != nil {
		t.Fatal("the in-flight intent has no submitted attempt", err)
	}
	expected, err := strconv.ParseUint(statusVersion, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	version, err := strconv.ParseUint(providerVersion, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	op := deliverypg.ReceiptFlowOperation()
	command, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	b := identity.CommandBinding{CommandID: command, TenantID: otpTenant, AnonymousFlowID: subject, RecordID: intent, ActorID: referenceReceiptActor,
		ActorKind: authorization.SubjectServiceAccount, OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: op.SchemaVersion,
		PolicyID: "otp-policy", PolicyVersion: 9, CorrelationID: string(command)}
	scope := authorization.DecisionContext{PolicyRevision: 9, CorrelationID: b.CorrelationID, Request: authorization.Request{Tenant: otpTenant,
		Subject: authorization.Subject{Kind: authorization.SubjectServiceAccount, ID: referenceReceiptActor}, Action: authorization.Action(op.OperationID),
		Resource: authorization.Resource{Type: p.resource(), ID: authorization.ResourceID(subject)}}}
	body, err := json.Marshal(map[string]any{"tenant_id": otpTenant, "provider": provider, "event_id": "reference-settle-" + intent, "intent_id": intent,
		"generation": generation, "status": uint8(delivery.StateDelivered), "observed_at": time.Now().UTC().Truncate(time.Microsecond).Format(time.RFC3339Nano)})
	if err != nil {
		t.Fatal(err)
	}
	callback := referenceSignReceipt(t, deliverypg.SignedReceiptCallback{TenantID: otpTenant, Provider: provider, ProviderConfigVersion: version,
		KeyID: referenceReceiptKeyID, SignedAt: time.Now().UTC(), Body: body})
	request := deliverypg.ReceiptCommandRequest{Binding: b, ActorScope: scope, ExpectedStatusVersion: expected, Callback: callback}
	if got, err := features.RecordDeliveryReceipt(ctx, request); err != nil || got != (delivery.ReceiptRecordResult{Advanced: true, State: delivery.StateDelivered}) {
		t.Fatal("the in-flight intent's delivered receipt was not recorded", err, got)
	}
}

func (p *referenceDeliveryReceiptProof) prove(t *testing.T, ctx context.Context, stores liveStores, features reference.FeatureSet) {
	t.Helper()
	var intent, subject, statusVersion, provider, providerVersion string
	var generation int64
	if err := stores.pool.Raw().QueryRow(ctx, `SELECT d.effect_id,d.subject_id,d.status_version::text,h.generation,d.provider,d.provider_version::text
 FROM identity.delivery_intents d JOIN identity.delivery_attempt_history h USING(deployment,tenant_id,effect_id)
 WHERE d.tenant_id=$1 AND d.state='submitted' AND NOT d.no_op
 AND EXISTS(SELECT 1 FROM identity.users u WHERE u.tenant_id=d.tenant_id AND u.user_id=d.subject_id)=$2
 ORDER BY h.started_at DESC LIMIT 1`, otpTenant, p.user).Scan(&intent, &subject, &statusVersion, &generation, &provider, &providerVersion); err != nil {
		t.Fatal("delivered OTP has no submitted intent awaiting a receipt", err)
	}
	expected, err := strconv.ParseUint(statusVersion, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	version, err := strconv.ParseUint(providerVersion, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	op := deliverypg.ReceiptFlowOperation()
	if p.user {
		op = deliverypg.ReceiptOperation()
	}
	command, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	b := identity.CommandBinding{CommandID: command, TenantID: otpTenant, RecordID: intent, ActorID: referenceReceiptActor,
		ActorKind: authorization.SubjectServiceAccount, OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: op.SchemaVersion,
		PolicyID: "otp-policy", PolicyVersion: 9, CorrelationID: string(command)}
	if p.user {
		b.UserID = identity.UserID(subject)
	} else {
		b.AnonymousFlowID = subject
	}
	scope := authorization.DecisionContext{PolicyRevision: 9, CorrelationID: b.CorrelationID, Request: authorization.Request{Tenant: otpTenant,
		Subject: authorization.Subject{Kind: authorization.SubjectServiceAccount, ID: referenceReceiptActor}, Action: authorization.Action(op.OperationID),
		Resource: authorization.Resource{Type: p.resource(), ID: authorization.ResourceID(subject)}}}
	wire := map[string]any{"tenant_id": otpTenant, "provider": provider, "event_id": "reference-receipt-event", "intent_id": intent,
		"generation": generation, "status": uint8(delivery.StateDelivered), "observed_at": time.Now().UTC().Truncate(time.Microsecond).Format(time.RFC3339Nano)}
	body, err := json.Marshal(wire)
	if err != nil {
		t.Fatal(err)
	}
	callback := referenceSignReceipt(t, deliverypg.SignedReceiptCallback{TenantID: otpTenant, Provider: provider, ProviderConfigVersion: version,
		KeyID: referenceReceiptKeyID, SignedAt: time.Now().UTC(), Body: body})
	request := deliverypg.ReceiptCommandRequest{Binding: b, ActorScope: scope, ExpectedStatusVersion: expected, Callback: callback}
	commands := func() int {
		t.Helper()
		var n int
		if err := stores.pool.Raw().QueryRow(ctx, `SELECT count(*) FROM identity.commands WHERE purpose=$1`, op.OperationID).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}

	// Forged, foreign-actor and policy-denied callbacks are refused before any
	// kernel reservation.
	forged := request
	forged.Callback.Signature[0] ^= 1
	if got, err := features.RecordDeliveryReceipt(ctx, forged); !errors.Is(err, delivery.ErrForbidden) || got != (delivery.ReceiptRecordResult{}) {
		t.Fatal("forged receipt signature was not refused", err)
	}
	foreign := request
	foreign.Binding.ActorID = "another-provider"
	foreign.ActorScope = request.ActorScope.Clone()
	foreign.ActorScope.Request.Subject.ID = "another-provider"
	if got, err := features.RecordDeliveryReceipt(ctx, foreign); !errors.Is(err, delivery.ErrForbidden) || got != (delivery.ReceiptRecordResult{}) {
		t.Fatal("receipt bound to another provider actor was not refused", err)
	}
	*p.permit = false
	if got, err := features.RecordDeliveryReceipt(ctx, request); !errors.Is(err, delivery.ErrForbidden) || got != (delivery.ReceiptRecordResult{}) {
		t.Fatal("policy-denied receipt was not refused", err)
	}
	*p.permit = true
	if commands() != 0 {
		t.Fatal("refused receipts reserved a kernel command")
	}

	// The authentic receipt advances the delivery once.
	want := delivery.ReceiptRecordResult{Advanced: true, State: delivery.StateDelivered}
	if got, err := features.RecordDeliveryReceipt(ctx, request); err != nil || got != want {
		t.Fatal("authentic receipt was not recorded", err, got)
	}
	if p.calls.Load() == 0 {
		t.Fatal("receipt bypassed the provider account policy")
	}
	var state, advanced string
	if err := stores.pool.Raw().QueryRow(ctx, `SELECT state,status_version::text FROM identity.delivery_intents WHERE tenant_id=$1 AND effect_id=$2`, otpTenant, intent).Scan(&state, &advanced); err != nil ||
		state != "confirmed" || advanced != strconv.FormatUint(expected+1, 10) {
		t.Fatal("receipt did not advance the delivery monotonically", state, advanced, err)
	}
	// A freshly re-signed identical body replays the original result.
	request.Callback.SignedAt = time.Now().UTC()
	request.Callback = referenceSignReceipt(t, request.Callback)
	if got, err := features.RecordDeliveryReceipt(ctx, request); err != nil || got != want {
		t.Fatal("receipt replay lost the original result", err, got)
	}
	// Changed evidence under the same command conflicts.
	changed := request
	wire["status"] = uint8(delivery.StateRejected)
	changed.Callback.Body, _ = json.Marshal(wire)
	changed.Callback = referenceSignReceipt(t, changed.Callback)
	if got, err := features.RecordDeliveryReceipt(ctx, changed); !errors.Is(err, delivery.ErrConflict) || got != (delivery.ReceiptRecordResult{}) {
		t.Fatal("changed receipt evidence reused the original command", err)
	}
	// A later receipt cannot move the delivery back with a stale fence.
	stale := changed
	stale.Binding.CommandID, _ = identity.NewCommandID()
	stale.Binding.CorrelationID = string(stale.Binding.CommandID)
	stale.ActorScope = changed.ActorScope.Clone()
	stale.ActorScope.CorrelationID = stale.Binding.CorrelationID
	if got, err := features.RecordDeliveryReceipt(ctx, stale); !errors.Is(err, delivery.ErrConflict) || got != (delivery.ReceiptRecordResult{}) {
		t.Fatal("stale receipt fence was not a conflict", err, got)
	}
	if commands() < 1 {
		t.Fatal("recorded receipt left no kernel command")
	}
	p.proved = true
}

const referenceReconcileActor = "lookup-service"

// referenceUnknownOutcomeSender hands the message to the journey's sender but
// reports the provider outcome as unknown, leaving the effect for reconciliation.
type referenceUnknownOutcomeSender struct {
	delivery.Sender
	sends *atomic.Int64
}

func (s referenceUnknownOutcomeSender) Send(ctx context.Context, a delivery.Attempt) (delivery.DeliveryResult, error) {
	result, err := s.Sender.Send(ctx, a)
	if err != nil || a.MessagePurpose != delivery.MessagePurposeOTPSignin {
		return result, err
	}
	// Only the sign-in OTP under test reports an unknown provider outcome.
	s.sends.Add(1)
	return delivery.DeliveryResult{State: delivery.StateOutcomeUnknown, ObservedAt: time.Now().UTC()}, nil
}

func TestReferencePostgresDeliveryReconcile(t *testing.T) {
	reconcile := &referenceDeliveryReconcileProof{permit: new(bool), sends: new(atomic.Int64)}
	fixture := &referenceEmailOTPSendDeliveryFixture{reconcile: reconcile}
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, emailSignin: "browser", emailOTPSendDelivery: fixture,
	})
	if !fixture.configured || !fixture.proved || !reconcile.proved {
		t.Fatal("outcome-unknown OTP did not reach the Reference reconcile proof")
	}
}

// referenceDeliveryReconcileProof settles the journey's outcome-unknown OTP
// delivery from provider evidence through the graph's ReconcileDelivery port.
// It is also the configured provider Querier, so it counts every lookup.
type referenceDeliveryReconcileProof struct {
	permit  *bool
	sends   *atomic.Int64
	queries atomic.Int64
	answer  atomic.Value // delivery.OutcomeObservation
	proved  bool
}

func (p *referenceDeliveryReconcileProof) QueryOutcome(ctx context.Context, q delivery.OutcomeQuery) (delivery.OutcomeObservation, error) {
	if err := ctx.Err(); err != nil {
		return delivery.OutcomeObservation{}, err
	}
	p.queries.Add(1)
	return p.answer.Load().(delivery.OutcomeObservation), nil
}

func (p *referenceDeliveryReconcileProof) configure(c *reference.StoreConfiguration) {
	c.Delivery.Enqueue.ReceiptTracking = true
	c.Delivery.Enqueue.Cancellation = true
	// The OTP sends' own custody provider profile, not a fixed version.
	version := c.OTP.ProviderVersion
	if _, ok := c.Delivery.Enqueue.Custody.ProviderProfiles[version]; !ok {
		panic("reconcile proof: OTP provider version has no custody profile")
	}
	c.Delivery.Enqueue.Reconciliation = &deliverypg.ReconciliationConfig{Timeout: time.Second, Concurrency: 1, Providers: []deliverypg.ReconciliationProvider{{
		TenantID: otpTenant, ProviderConfigVersion: version, ActorID: referenceReconcileActor, Querier: p,
	}}}
	*p.permit = true
}

func (p *referenceDeliveryReconcileProof) sender(next delivery.Sender) delivery.Sender {
	return referenceUnknownOutcomeSender{Sender: next, sends: p.sends}
}

func (p *referenceDeliveryReconcileProof) authorize(base authorization.Service) authorization.Service {
	return referenceDeliveryReconcilePolicy{base: base, permit: p.permit}
}

type referenceDeliveryReconcilePolicy struct {
	base   authorization.Service
	permit *bool
}

func (p referenceDeliveryReconcilePolicy) Decide(ctx context.Context, c authorization.DecisionContext) (authorization.Decision, error) {
	if err := ctx.Err(); err != nil {
		return authorization.Decision{}, err
	}
	r := c.Request
	if r.Action == authorization.Action(deliverypg.ReconcileOperation().OperationID) {
		if *p.permit && string(r.Tenant) == otpTenant && c.PolicyRevision == 9 && r.Subject.Kind == authorization.SubjectServiceAccount && r.Subject.ID == referenceReconcileActor && r.Resource.Type == "identity.anonymous-flow" {
			return authorization.Decision{Outcome: authorization.Allow, Revision: 9}, nil
		}
		return authorization.Decision{Outcome: authorization.Deny, Revision: 9}, nil
	}
	return p.base.Decide(ctx, c)
}

func (p *referenceDeliveryReconcileProof) prove(t *testing.T, ctx context.Context, stores liveStores, features reference.FeatureSet) {
	t.Helper()
	var intent, subject, statusVersion string
	var generation int64
	if err := stores.pool.Raw().QueryRow(ctx, `SELECT d.effect_id,d.subject_id,d.status_version::text,h.generation
 FROM identity.delivery_intents d JOIN identity.delivery_attempt_history h USING(deployment,tenant_id,effect_id)
 WHERE d.tenant_id=$1 AND d.state='outcome-unknown'
 AND NOT EXISTS(SELECT 1 FROM identity.users u WHERE u.tenant_id=d.tenant_id AND u.user_id=d.subject_id)
 ORDER BY h.started_at DESC LIMIT 1`, otpTenant).Scan(&intent, &subject, &statusVersion, &generation); err != nil {
		t.Fatal("unknown provider outcome left no outcome-unknown delivery", err)
	}
	expected, err := strconv.ParseUint(statusVersion, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	sends := p.sends.Load()
	op := deliverypg.ReconcileFlowOperation()
	command, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	b := identity.CommandBinding{CommandID: command, TenantID: otpTenant, AnonymousFlowID: subject, RecordID: intent, ActorID: referenceReconcileActor,
		ActorKind: authorization.SubjectServiceAccount, OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: op.SchemaVersion,
		PolicyID: "otp-policy", PolicyVersion: 9, CorrelationID: string(command)}
	scope := authorization.DecisionContext{PolicyRevision: 9, CorrelationID: b.CorrelationID, Request: authorization.Request{Tenant: otpTenant,
		Subject: authorization.Subject{Kind: authorization.SubjectServiceAccount, ID: referenceReconcileActor}, Action: authorization.Action(op.OperationID),
		Resource: authorization.Resource{Type: "identity.anonymous-flow", ID: authorization.ResourceID(subject)}}}
	request := deliverypg.ReconcileCommandRequest{Binding: b, ActorScope: scope, ExpectedStatusVersion: expected, Generation: uint32(generation)}
	p.answer.Store(delivery.OutcomeObservation{State: delivery.StateDelivered, ObservedAt: time.Now().UTC().Truncate(time.Microsecond)})

	// A denied or foreign-actor worker never reaches the provider.
	*p.permit = false
	if _, err := features.ReconcileDelivery(ctx, request); !errors.Is(err, delivery.ErrForbidden) || p.queries.Load() != 0 {
		t.Fatal("policy-denied reconciliation reached the provider", err)
	}
	*p.permit = true
	foreign := request
	foreign.Binding.ActorID = "another-worker"
	foreign.ActorScope = request.ActorScope.Clone()
	foreign.ActorScope.Request.Subject.ID = "another-worker"
	if _, err := features.ReconcileDelivery(ctx, foreign); !errors.Is(err, delivery.ErrForbidden) || p.queries.Load() != 0 {
		t.Fatal("unconfigured worker reached the provider", err)
	}

	// Provider evidence settles the unknown outcome once.
	settled, err := features.ReconcileDelivery(ctx, request)
	if err != nil || settled.State != delivery.StateDelivered || settled.Retryable || settled.Checkpoint != "" || p.queries.Load() != 1 {
		t.Fatal("provider evidence did not settle the unknown delivery", err, settled)
	}
	var state, advanced string
	if err := stores.pool.Raw().QueryRow(ctx, `SELECT state,status_version::text FROM identity.delivery_intents WHERE tenant_id=$1 AND effect_id=$2`, otpTenant, intent).Scan(&state, &advanced); err != nil ||
		state != "confirmed" || advanced != strconv.FormatUint(expected+1, 10) {
		t.Fatal("reconciliation did not confirm the delivery once", state, advanced, err)
	}
	// Exact replay returns the original result without another lookup.
	if replay, err := features.ReconcileDelivery(ctx, request); err != nil || replay != settled || p.queries.Load() != 1 {
		t.Fatal("reconcile replay queried the provider again or changed its result", err)
	}
	// A stale fence after settlement cannot reopen it.
	again := request
	again.Binding.CommandID, _ = identity.NewCommandID()
	again.Binding.CorrelationID = string(again.Binding.CommandID)
	again.ActorScope = request.ActorScope.Clone()
	again.ActorScope.CorrelationID = again.Binding.CorrelationID
	if got, err := features.ReconcileDelivery(ctx, again); !errors.Is(err, delivery.ErrConflict) {
		t.Fatal("stale reconciliation fence was not a conflict", err, got)
	}
	// Reconciliation never resubmits the message.
	if p.sends.Load() != sends {
		t.Fatal("reconciliation resubmitted the delivery")
	}
	p.proved = true
}
