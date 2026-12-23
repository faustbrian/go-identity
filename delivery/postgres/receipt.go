package postgres

import (
	"context"
	"crypto/hmac"
	"encoding/json"
	"errors"
	"strconv"
	"time"

	"github.com/faustbrian/go-identity/delivery"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// Private borrowed effect phase only. The public composition must authenticate
// callback evidence before this call, authorize current exact scope, enlist
// audit/lifecycle under the existing kernel coordinator and recover its original
// command. NamespaceKey must be that deployment's immutable admission key.
// This primitive has no pool, deadline, provider, command journal or transaction
// closure; results remain provisional until its caller commits.
type receiptStore struct {
	deployment                string
	namespaceKey              [32]byte
	notificationRetryTracking bool
}

func (s *receiptStore) digests(q delivery.ReceiptRecordRequest) ([32]byte, [32]byte) {
	eventWire, _ := json.Marshal([]string{string(q.TenantID), q.Provider, q.ProviderEventID})
	defer clear(eventWire)
	event := custodyMAC(s.namespaceKey, "identity-delivery-provider-event-v1", []byte(s.deployment), eventWire)
	evidenceWire, _ := json.Marshal([]string{string(q.IntentID), strconv.FormatUint(uint64(q.Generation), 10), strconv.FormatUint(uint64(q.Status), 10), q.ObservedAt.UTC().Format(time.RFC3339Nano)})
	defer clear(evidenceWire)
	evidence := custodyMAC(s.namespaceKey, "identity-delivery-provider-evidence-v1", event[:], evidenceWire)
	// Command idempotency is owned by the kernel; the same authenticated event
	// may arrive under a new command without becoming a second provider effect.
	return event, evidence
}

func (s *receiptStore) recordIn(ctx context.Context, sql cancellationSQL, q delivery.ReceiptRecordRequest, target deliveryTarget) (delivery.ReceiptRecordResult, error) {
	if s == nil || q.Validate() != nil {
		return delivery.ReceiptRecordResult{}, delivery.ErrInvalidInput
	}
	event, evidence := s.digests(q)
	return s.recordEvidenceIn(ctx, sql, q, target, event, evidence)
}

// Only owned command decoding supplies precomputed evidence digests. Raw
// callback identities must never become kernel-journal fields.
func (s *receiptStore) recordEvidenceIn(ctx context.Context, sql cancellationSQL, q delivery.ReceiptRecordRequest, target deliveryTarget, event, evidence [32]byte) (delivery.ReceiptRecordResult, error) {
	subject := target.subject
	if ctx == nil || s == nil || !safeID(s.deployment, false) || s.namespaceKey == ([32]byte{}) || event == ([32]byte{}) || evidence == ([32]byte{}) || sql.scan == nil || sql.exec == nil || q.Validate() != nil || validateCancellation(delivery.CancelRequest{TenantID: q.TenantID, IntentID: q.IntentID, Reason: "provider-receipt"}, subject) != nil {
		return delivery.ReceiptRecordResult{}, delivery.ErrInvalidInput
	}
	if err := ctx.Err(); err != nil {
		return delivery.ReceiptRecordResult{}, err
	}
	var current deliveryStatus
	var provider string
	var bindingAAD []byte
	err := sql.scan(ctx, `SELECT state,provider,no_op,binding_aad FROM identity.delivery_intents WHERE deployment=$1 AND tenant_id=$2 AND effect_id=$3 AND subject_id=$4 FOR UPDATE`, []any{s.deployment, string(q.TenantID), string(q.IntentID), subject}, &current.state, &provider, &current.noop, &bindingAAD)
	if errors.Is(err, pgx.ErrNoRows) {
		return delivery.ReceiptRecordResult{}, delivery.ErrNotFound
	}
	if err != nil {
		return delivery.ReceiptRecordResult{}, attemptFailure(ctx, err)
	}
	if _, err := decodeTargetBinding(bindingAAD, s.deployment, string(q.TenantID), string(q.IntentID), target); err != nil {
		return delivery.ReceiptRecordResult{}, err
	}
	if provider != q.Provider || current.noop {
		return delivery.ReceiptRecordResult{}, delivery.ErrForbidden
	}
	var prior []byte
	var recordedState int64
	err = sql.scan(ctx, `SELECT evidence_digest,result_state::bigint FROM identity.delivery_receipts WHERE deployment=$1 AND tenant_id=$2 AND provider=$3 AND event_digest=$4`, []any{s.deployment, string(q.TenantID), q.Provider, event[:]}, &prior, &recordedState)
	if err == nil {
		if !hmac.Equal(prior, evidence[:]) {
			return delivery.ReceiptRecordResult{}, delivery.ErrConflict
		}
		if recordedState < 2 || recordedState > 12 {
			return delivery.ReceiptRecordResult{}, delivery.ErrUnavailable
		}
		return delivery.ReceiptRecordResult{Deduplicated: true, State: delivery.DeliveryState(recordedState)}, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return delivery.ReceiptRecordResult{}, attemptFailure(ctx, err)
	}
	// Serialize against all worker/cancellation writers in the same intent->
	// processing lock order. Replay above never re-applies an old generation.
	err = sql.scan(ctx, `SELECT generation,lease_owner IS NOT NULL AND lease_until>clock_timestamp() FROM identity.delivery_processing WHERE deployment=$1 AND tenant_id=$2 AND effect_id=$3 FOR UPDATE`, []any{s.deployment, string(q.TenantID), string(q.IntentID)}, &current.generation, &current.live)
	if errors.Is(err, pgx.ErrNoRows) {
		return delivery.ReceiptRecordResult{}, delivery.ErrConflict
	}
	if err != nil {
		return delivery.ReceiptRecordResult{}, attemptFailure(ctx, err)
	}
	if current.generation != int64(q.Generation) {
		return delivery.ReceiptRecordResult{}, delivery.ErrConflict
	}
	var outcome *int64
	err = sql.scan(ctx, `SELECT outcome::bigint,provider_reference_digest IS NOT NULL FROM identity.delivery_attempt_history WHERE deployment=$1 AND tenant_id=$2 AND effect_id=$3 AND generation=$4`, []any{s.deployment, string(q.TenantID), string(q.IntentID), current.generation}, &outcome, &current.reference)
	if errors.Is(err, pgx.ErrNoRows) {
		return delivery.ReceiptRecordResult{}, delivery.ErrConflict
	}
	if err != nil {
		return delivery.ReceiptRecordResult{}, attemptFailure(ctx, err)
	}
	if outcome != nil {
		if *outcome < 1 || *outcome > 12 {
			return delivery.ReceiptRecordResult{}, delivery.ErrUnavailable
		}
		value := int16(*outcome)
		current.outcome = &value
	}
	observed, err := loadReceiptProjection(ctx, sql, s.deployment, q.TenantID, q.IntentID, &current)
	if err != nil {
		return delivery.ReceiptRecordResult{}, err
	}
	status, err := current.result()
	if err != nil {
		return delivery.ReceiptRecordResult{}, err
	}
	snapshot := delivery.ReceiptSnapshot{State: status.State, Generation: q.Generation, ObservedAt: observed}
	// PostgreSQL's microsecond timestamp profile must own comparison precision,
	// not accidentally round two provider observations into a different order.
	// Keep the exact authenticated time in the fingerprint, but fail closed on
	// conflicting states that normalize to the same stored instant.
	normalized := q
	normalized.ObservedAt = q.ObservedAt.UTC().Truncate(time.Microsecond)
	decision, err := delivery.DecideReceipt(snapshot, normalized)
	if err != nil {
		return delivery.ReceiptRecordResult{}, err
	}
	if s.notificationRetryTracking && snapshot.State == delivery.StateRetryWait && decision.Advanced && decision.State == delivery.StateOutcomeUnknown {
		var settled bool
		if err := sql.scan(ctx, notificationRetryMarkerSQL, []any{s.deployment, string(q.TenantID), string(q.IntentID), int64(q.Generation)}, &settled); err != nil {
			return delivery.ReceiptRecordResult{}, attemptFailure(ctx, err)
		}
		if settled {
			// Later uncertainty is not positive evidence against a settled
			// no-success observation of this same generation. Preserve the
			// original immutable due fence and observation watermark.
			decision = delivery.ReceiptDecision{State: snapshot.State, ObservedAt: snapshot.ObservedAt}
		}
	}
	if decision.Advanced || decision.ErasePayload {
		state := current.state
		if decision.Advanced {
			state = durableCompletionState(decision.State)
		}
		if state == "" {
			return delivery.ReceiptRecordResult{}, delivery.ErrUnavailable
		}
		if err := sql.exec(ctx, `UPDATE identity.delivery_intents SET state=$4,ciphertext=CASE WHEN $5 THEN NULL ELSE ciphertext END,envelope_key_id=CASE WHEN $5 THEN NULL ELSE envelope_key_id END,payload_erased_at=CASE WHEN $5 THEN COALESCE(payload_erased_at,clock_timestamp()) ELSE payload_erased_at END WHERE deployment=$1 AND tenant_id=$2 AND effect_id=$3`, s.deployment, string(q.TenantID), string(q.IntentID), state, decision.ErasePayload); err != nil {
			return delivery.ReceiptRecordResult{}, attemptFailure(ctx, err)
		}
		// Definitive provider evidence fences competing worker completion and
		// future retries. Unknown evidence keeps an original live worker fence;
		// neither path renews the lease or performs any external invocation.
		definitive := decision.State == delivery.StateAccepted || decision.ErasePayload
		if err := sql.exec(ctx, `UPDATE identity.delivery_processing SET next_attempt_at=NULL,lease_owner=CASE WHEN $5 THEN NULL ELSE lease_owner END,lease_until=CASE WHEN $5 THEN NULL ELSE lease_until END WHERE deployment=$1 AND tenant_id=$2 AND effect_id=$3 AND generation=$4`, s.deployment, string(q.TenantID), string(q.IntentID), current.generation, definitive); err != nil {
			return delivery.ReceiptRecordResult{}, attemptFailure(ctx, err)
		}
	}
	return s.insertReceiptEvidence(ctx, sql, q, event, evidence, decision)
}

const notificationRetryMarkerSQL = `SELECT EXISTS(SELECT 1 FROM identity.delivery_reconciliation_checkpoints WHERE deployment=$1 AND tenant_id=$2 AND effect_id=$3 AND generation=$4 AND retry_not_before IS NOT NULL)`

func (s *receiptStore) insertReceiptEvidence(ctx context.Context, sql cancellationSQL, q delivery.ReceiptRecordRequest, event, evidence [32]byte, decision delivery.ReceiptDecision) (delivery.ReceiptRecordResult, error) {
	var watermark any
	if !decision.ObservedAt.IsZero() {
		watermark = decision.ObservedAt
	}
	if err := sql.exec(ctx, `INSERT INTO identity.delivery_receipts(deployment,tenant_id,provider,event_digest,evidence_digest,effect_id,generation,result_state,advanced,observed_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`, s.deployment, string(q.TenantID), q.Provider, event[:], evidence[:], string(q.IntentID), int64(q.Generation), int16(decision.State), decision.Advanced, watermark); err != nil {
		var collision *pgconn.PgError
		if errors.As(err, &collision) && collision.Code == "23505" {
			return delivery.ReceiptRecordResult{}, delivery.ErrConflict
		}
		return delivery.ReceiptRecordResult{}, attemptFailure(ctx, err)
	}
	return delivery.ReceiptRecordResult{Advanced: decision.Advanced, State: decision.State}, nil
}

// The caller owns the locked intent/generation and has selected ReceiptVersion.
// Use the same classification as public single-statement status, without
// rewriting original worker outcomes or allowing a stale receipt to overwrite
// a newer terminal effect. Borrowed Work supports nullable int64, not int16.
func loadReceiptProjection(ctx context.Context, sql cancellationSQL, deployment string, tenant delivery.TenantID, intent delivery.IntentID, current *deliveryStatus) (time.Time, error) {
	if ctx == nil || sql.scan == nil || current == nil || current.generation < 1 || current.generation > 4294967295 {
		return time.Time{}, delivery.ErrInvalidInput
	}
	var observed *time.Time
	var state int64
	err := sql.scan(ctx, `SELECT result_state::bigint,observed_at FROM identity.delivery_receipts WHERE deployment=$1 AND tenant_id=$2 AND effect_id=$3 AND generation=$4 ORDER BY observed_at DESC NULLS LAST,event_digest LIMIT 1`, []any{deployment, string(tenant), string(intent), current.generation}, &state, &observed)
	if errors.Is(err, pgx.ErrNoRows) {
		return time.Time{}, nil
	}
	if err != nil {
		return time.Time{}, attemptFailure(ctx, err)
	}
	if state < 2 || state > 12 {
		return time.Time{}, delivery.ErrUnavailable
	}
	bounded := int16(state)
	current.receipt = &bounded
	if observed != nil {
		return observed.UTC(), nil
	}
	return time.Time{}, nil
}
