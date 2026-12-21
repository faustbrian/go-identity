package postgres

import (
	"context"
	"crypto/hmac"
	"errors"
	"math"
	"strconv"
	"time"

	"github.com/faustbrian/go-identity/delivery"
	identitypostgres "github.com/faustbrian/go-identity/postgres"
	"github.com/jackc/pgx/v5"
)

type notificationReconciliationRetry struct {
	spec                           NotificationRetryProfile
	policy                         delivery.CompletionPolicy
	providerVersion, policyVersion uint64
	policyDigest                   [32]byte
}

type reconciliationRetryEvidence struct {
	profile    *notificationReconciliationRetry
	codec      *payloadCodec
	retryAfter time.Duration
}

func (p *notificationReconciliationRetry) matchesBinding(bound payloadBinding) bool {
	return p != nil && !bound.NoOpEquivalent && bound.Command.OperationID == EnqueueOperation().OperationID && bound.Intent.Purpose == "notification" && bound.Intent.TemplateID == p.spec.TemplateID && uint64(bound.Intent.TemplateVersion) == p.spec.TemplateVersion && bound.Intent.ProviderConfigVersion == p.providerVersion && bound.PolicyVersion == p.policyVersion
}

// recordNotificationRetry borrows the reconciliation transaction after its
// intent, generation and checkpoint fences. The original envelope is verified
// locally, never decrypted here. No callback or new lease is permitted.
func (s *receiptStore) recordNotificationRetry(ctx context.Context, sql cancellationSQL, q delivery.ReceiptRecordRequest, subject string, event, evidence [32]byte, state string, selected *reconciliationRetryEvidence) (delivery.ReceiptRecordResult, time.Time, error) {
	fail := func(err error) (delivery.ReceiptRecordResult, time.Time, error) {
		return delivery.ReceiptRecordResult{}, time.Time{}, err
	}
	if state != "outcome-unknown" || selected == nil || selected.profile == nil || selected.codec == nil || q.Status != delivery.StateTransientFailure {
		return fail(delivery.ErrConflict)
	}
	profile := selected.profile
	var aad, policyDigest []byte
	var envelope identitypostgres.DeliveryEnvelope
	var effectIndex, attempts, outcome int64
	var cancelled, leased, reference bool
	var now, expires, started time.Time
	var priorDue *time.Time
	err := sql.scan(ctx, notificationRetrySnapshotSQL, []any{s.deployment, string(q.TenantID), string(q.IntentID), int64(q.Generation), profile.spec.TemplateID, int64(profile.spec.TemplateVersion), strconv.FormatUint(profile.providerVersion, 10), strconv.FormatUint(profile.policyVersion, 10), profile.policyDigest[:]}, &aad, &effectIndex, &envelope.KeyID, &envelope.Ciphertext, &attempts, &policyDigest, &cancelled, &leased, &expires, &now, &started, &outcome, &reference, &priorDue)
	if errors.Is(err, pgx.ErrNoRows) {
		return fail(delivery.ErrConflict)
	}
	if err != nil {
		return fail(attemptFailure(ctx, err))
	}
	defer clear(envelope.Ciphertext)
	if effectIndex < 0 || effectIndex > math.MaxUint16 || attempts < 1 || attempts > 10 || cancelled || leased || reference || outcome != int64(delivery.StateOutcomeUnknown) || !hmac.Equal(policyDigest, profile.policyDigest[:]) || q.ObservedAt.Before(started) {
		return fail(delivery.ErrConflict)
	}
	envelope.EffectIndex = uint16(effectIndex)
	bound, err := selected.codec.restore(aad, envelope)
	if err != nil {
		return fail(err)
	}
	if bound.Deployment != s.deployment || string(bound.Command.TenantID) != string(q.TenantID) || string(bound.Command.UserID) != subject || bound.Intent.SubjectID != subject || bound.Intent.EffectID != string(q.IntentID) || !profile.matchesBinding(bound) || bound.Provider != q.Provider || !bound.Intent.ExpiresAt.Equal(expires) {
		return fail(delivery.ErrConflict)
	}
	current := deliveryStatus{state: state, generation: int64(q.Generation)}
	observed, err := loadReceiptProjection(ctx, sql, s.deployment, q.TenantID, q.IntentID, &current)
	if err != nil {
		return fail(err)
	}
	if !observed.IsZero() && !q.ObservedAt.After(observed) || current.receipt != nil && delivery.DeliveryState(*current.receipt) != delivery.StateOutcomeUnknown {
		return fail(delivery.ErrConflict)
	}
	decision, err := profile.policy.Decide(ctx, delivery.CompletionSnapshot{State: delivery.StateAttempting, Generation: q.Generation, ExpectedGeneration: q.Generation, AttemptNumber: uint8(attempts), Now: now.UTC(), ValidUntil: expires.UTC()}, delivery.DeliveryResult{State: delivery.StateTransientFailure, ObservedAt: q.ObservedAt, RetryAfter: selected.retryAfter})
	if err != nil {
		return fail(err)
	}
	if decision.State != delivery.StateRetryWait {
		// This profile cannot settle a missing, expired, exhausted or cancelled
		// payload into retry-wait. Other reconciliation evidence remains usable.
		return fail(delivery.ErrConflict)
	}
	due := decision.NextAttemptAt.Truncate(time.Microsecond)
	if due.Before(decision.NextAttemptAt) {
		due = due.Add(time.Microsecond)
	}
	if priorDue != nil && priorDue.After(due) {
		due = priorDue.UTC()
	}
	if !due.Before(expires) {
		return fail(delivery.ErrConflict)
	}
	// Legacy and current ordinary workers see no ordinary due entry. Only
	// the explicit resubmission owner can read the scheduled checkpoint.
	if err := sql.exec(ctx, `UPDATE identity.delivery_processing SET next_attempt_at=NULL WHERE deployment=$1 AND tenant_id=$2 AND effect_id=$3 AND generation=$4`, s.deployment, string(q.TenantID), string(q.IntentID), int64(q.Generation)); err != nil {
		return fail(attemptFailure(ctx, err))
	}
	if err := sql.exec(ctx, `UPDATE identity.delivery_intents SET state='retry-wait' WHERE deployment=$1 AND tenant_id=$2 AND effect_id=$3`, s.deployment, string(q.TenantID), string(q.IntentID)); err != nil {
		return fail(attemptFailure(ctx, err))
	}
	result, err := s.insertReceiptEvidence(ctx, sql, q, event, evidence, delivery.ReceiptDecision{State: delivery.StateRetryWait, ObservedAt: q.ObservedAt, Advanced: true})
	if err != nil {
		return fail(err)
	}
	return result, due, nil
}

const notificationRetrySnapshotSQL = `SELECT i.binding_aad,i.effect_index::bigint,i.envelope_key_id,i.ciphertext,p.attempt_number::bigint,p.policy_digest,p.cancel_requested,p.lease_owner IS NOT NULL,i.expires_at,clock_timestamp(),h.started_at,h.outcome::bigint,h.provider_reference_digest IS NOT NULL,p.next_attempt_at
FROM identity.delivery_intents i
JOIN identity.delivery_processing p USING(deployment,tenant_id,effect_id)
JOIN identity.delivery_attempt_history h ON h.deployment=p.deployment AND h.tenant_id=p.tenant_id AND h.effect_id=p.effect_id AND h.generation=p.generation
WHERE i.deployment=$1 AND i.tenant_id=$2 AND i.effect_id=$3 AND p.generation=$4 AND i.ciphertext IS NOT NULL AND i.envelope_key_id IS NOT NULL AND h.outcome IS NOT NULL AND i.command_purpose='identity.delivery.enqueue' AND i.purpose='notification' AND i.template_id=$5 AND i.template_version=$6 AND i.provider_version=$7::numeric AND i.policy_version=$8::numeric AND p.policy_digest=$9`

// Used only inside the existing explicit Resubmit transaction. A generation
// has at most one immutable reconciled due value. If later uncertainty returns
// the intent to unknown, do not shorten its already recorded schedule.
const notificationResubmitSQL = `SELECT i.binding_aad,i.effect_index,i.envelope_key_id,i.ciphertext,p.generation,p.attempt_number,p.policy_digest,GREATEST(p.next_attempt_at,r.retry_not_before),r.retry_not_before IS NOT NULL,i.state
FROM identity.delivery_intents i
JOIN identity.delivery_processing p USING(deployment,tenant_id,effect_id)
LEFT JOIN identity.delivery_reconciliation_checkpoints r ON r.deployment=p.deployment AND r.tenant_id=p.tenant_id AND r.effect_id=p.effect_id AND r.generation=p.generation AND r.retry_not_before IS NOT NULL
WHERE i.deployment=$1 AND i.tenant_id=$2 AND i.effect_id=$3 AND i.provider_version=$4::numeric AND i.policy_version=$5::numeric AND NOT i.no_op AND i.expires_at>clock_timestamp() AND i.ciphertext IS NOT NULL AND p.generation=$6 AND p.lease_owner IS NULL AND NOT p.cancel_requested AND (i.state='outcome-unknown' OR (i.state='retry-wait' AND p.next_attempt_at IS NULL AND r.retry_not_before IS NOT NULL)) FOR UPDATE OF i SKIP LOCKED`
