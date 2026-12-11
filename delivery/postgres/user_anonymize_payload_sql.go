package postgres

import (
	"context"
	"math"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/delivery"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/jackc/pgx/v5"
)

const queuedPayloadIndexReadySQL = `SELECT EXISTS (
 SELECT 1 FROM pg_catalog.pg_index i
 WHERE i.indexrelid=pg_catalog.to_regclass('identity.identity_delivery_payload_account')
 AND i.indrelid=pg_catalog.to_regclass('identity.delivery_intents')
 AND i.indisvalid AND i.indisready AND i.indislive
)`

const queuedPayloadCandidatesSQL = `SELECT effect_id,effect_index,binding_aad,envelope_key_id,ciphertext
 FROM identity.delivery_intents
 WHERE deployment=$1 AND tenant_id=$2 AND identity.delivery_binding_user(binding_aad) COLLATE "C"=$3::identity.directory_id
 AND ciphertext IS NOT NULL AND identity.delivery_binding_user(binding_aad) IS NOT NULL
 AND state IN ('planned','retry-wait')
 ORDER BY state,effect_id LIMIT $4::integer FOR UPDATE`

func (s *UserAnonymizePayloadCleaner) lockedUserPayloads(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope, limit int32, plan anonymizePayloadBatchPlan) ([]payloadBinding, bool, error) {
	// A failed concurrent build can leave the name behind without an index
	// the planner can use. Do not select candidates in that state.
	var ready bool
	if err := tx.QueryRow(ctx, plan.readySQL).Scan(&ready); err != nil {
		return nil, false, attemptFailure(ctx, err)
	}
	if !ready {
		return nil, false, delivery.ErrUnavailable
	}

	rows, err := tx.Query(ctx, plan.candidatesSQL, s.custody.deployment, string(scope.TenantID), string(scope.UserID), limit+1)
	if err != nil {
		return nil, false, attemptFailure(ctx, err)
	}
	defer rows.Close()
	batch := make([]payloadBinding, 0, limit)
	var more bool
	for rows.Next() {
		if len(batch) == int(limit) {
			more = true
			break
		}
		var effect string
		var index int32
		var aad []byte
		var envelope kernel.DeliveryEnvelope
		if err := rows.Scan(&effect, &index, &aad, &envelope.KeyID, &envelope.Ciphertext); err != nil || index < 0 || index > math.MaxUint16 {
			clear(envelope.Ciphertext)
			return nil, false, delivery.ErrUnavailable
		}
		envelope.EffectIndex = uint16(index)
		binding, err := s.custody.codec.restore(aad, envelope)
		clear(envelope.Ciphertext)
		// The index is not authorization. Recheck the native authenticated
		// scope and never reinterpret a legacy effect label as account identity.
		if err != nil || !matchesUserPayloadOwner(binding, s.custody.deployment, scope.TenantID, scope.UserID, effect) {
			return nil, false, delivery.ErrUnavailable
		}
		batch = append(batch, binding)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, false, attemptFailure(ctx, err)
	}
	return batch, more, nil
}

func matchesUserPayloadOwner(b payloadBinding, deployment string, tenant identity.TenantID, user identity.UserID, effect string) bool {
	return b.Deployment == deployment && b.Command.TenantID == tenant && b.Command.UserID == user &&
		b.Command.AnonymousFlowID == "" && b.Intent.EffectID == effect && !b.NoOpEquivalent
}

const eraseQueuedPayloadSQL = `UPDATE identity.delivery_intents
 SET state=CASE WHEN expires_at<=clock_timestamp() THEN 'expired' ELSE 'cancelled' END,
 ciphertext=NULL,envelope_key_id=NULL,payload_erased_at=clock_timestamp()
 WHERE deployment=$1 AND tenant_id=$2 AND effect_id=$3
 AND ciphertext IS NOT NULL AND state IN ('planned','retry-wait') RETURNING state`

const eraseQueuedProcessingSQL = `UPDATE identity.delivery_processing
 SET cancel_requested=true,next_attempt_at=NULL
 WHERE deployment=$1 AND tenant_id=$2 AND effect_id=$3`

func (s *UserAnonymizePayloadCleaner) eraseQueuedPayload(ctx context.Context, tx pgx.Tx, b payloadBinding) error {
	var state string
	if err := tx.QueryRow(ctx, eraseQueuedPayloadSQL, b.Deployment, string(b.Command.TenantID), b.Intent.EffectID).Scan(&state); err != nil {
		return attemptFailure(ctx, err)
	}
	if _, err := tx.Exec(ctx, eraseQueuedProcessingSQL, b.Deployment, string(b.Command.TenantID), b.Intent.EffectID); err != nil {
		return attemptFailure(ctx, err)
	}
	transition := identity.DeliverySecurityCancelled
	if state == "expired" {
		transition = identity.DeliverySecurityExpired
	}
	return s.audit.stage(ctx, tx, b.Deployment, b, transition)
}
