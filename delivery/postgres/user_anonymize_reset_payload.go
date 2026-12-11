package postgres

import (
	"context"
	"encoding/base64"
	"errors"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/delivery"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/jackc/pgx/v5"
)

// UserAnonymizeResetPayloadResult describes one processed window of retained
// native email-reset origins. NextAfter is the last inspected origin, even if
// its payload was absent or already retired. More does not imply more eligible
// payload, and its absence does not acknowledge the delivery consumer.
type UserAnonymizeResetPayloadResult struct {
	Erased    int
	NextAfter identity.CommandID
	More      bool
	Held      bool
}

// EraseQueuedEmailReset retires queued native email/password-reset delivery for
// the exact admitted account and generation. Apply Capability's optional
// password-reset delivery origin index after its normal migrations, and install
// the delivery state and protected audit schemas first. Pass an empty after to
// begin, then use NextAfter while More is true; limit bounds the window to 1..16
// origins. Hold leaves the input window unchanged. On error, retry the same
// scope and cursor. This preserves commands and grants, never calls a provider,
// and leaves in-flight deliveries untouched.
func (s *UserAnonymizePayloadCleaner) EraseQueuedEmailReset(ctx context.Context, scope kernel.UserAnonymizeCascadeScope, after identity.CommandID, limit int) (UserAnonymizeResetPayloadResult, error) {
	var page UserAnonymizeResetPayloadResult
	if limit < 1 || limit > 16 {
		return page, delivery.ErrInvalidInput
	}
	if after != "" {
		if _, err := identity.ParseCommandID(string(after)); err != nil {
			return page, delivery.ErrInvalidInput
		}
	}
	result, err := s.eraseAdmittedPayloads(ctx, scope, func(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope) ([]payloadBinding, bool, error) {
		origins, err := queuedResetOrigins(ctx, tx, scope, after, int32(limit+1))
		if err != nil {
			return nil, false, err
		}
		page.More = len(origins) > limit
		if page.More {
			origins = origins[:limit]
		}
		batch := make([]payloadBinding, 0, len(origins))
		for _, origin := range origins {
			// Native reset issues one grant per command. Multiple retained rows
			// for one origin still identify only one delivery effect.
			if origin == page.NextAfter {
				continue
			}
			binding, found, err := s.lockedResetPayload(ctx, tx, scope.TenantID, origin)
			if err != nil {
				return nil, false, err
			}
			if found {
				batch = append(batch, binding)
			}
			page.NextAfter = origin
		}
		return batch, page.More, nil
	}, s.eraseQueuedPayload)
	if err != nil {
		return UserAnonymizeResetPayloadResult{}, err
	}
	page.Erased, page.Held = result.erased, result.held
	return page, nil
}

const queuedResetOriginIndexReadySQL = `SELECT EXISTS (
 SELECT 1 FROM pg_catalog.pg_index i
 WHERE i.indexrelid=pg_catalog.to_regclass('public.capability_password_reset_delivery_origins')
 AND i.indrelid=pg_catalog.to_regclass('public.capability_identity_one_use')
 AND i.indisvalid AND i.indisready AND i.indislive
)`

// The original capability subject is selected by native recipient admission.
// Do not use the anonymous delivery label or current grant status as ownership.
const queuedResetOriginsSQL = `SELECT origin_command_id
 FROM public.capability_identity_one_use
 WHERE tenant_id=$1 AND subject_id=$2
 AND purpose='identity.password.reset-complete'
 AND subject_id IS NOT NULL AND origin_command_id IS NOT NULL
 AND origin_command_id>$3
 ORDER BY origin_command_id LIMIT $4`

func queuedResetOrigins(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope, after identity.CommandID, fetch int32) ([]identity.CommandID, error) {
	var ready bool
	if err := tx.QueryRow(ctx, queuedResetOriginIndexReadySQL).Scan(&ready); err != nil {
		return nil, attemptFailure(ctx, err)
	}
	if !ready {
		return nil, delivery.ErrUnavailable
	}
	rows, err := tx.Query(ctx, queuedResetOriginsSQL, string(scope.TenantID), string(scope.UserID), string(after), fetch)
	if err != nil {
		return nil, attemptFailure(ctx, err)
	}
	defer rows.Close()
	var origins []identity.CommandID
	for rows.Next() {
		var raw string
		if err := rows.Scan(&raw); err != nil {
			return nil, attemptFailure(ctx, err)
		}
		command, err := identity.ParseCommandID(raw)
		if err != nil {
			return nil, delivery.ErrUnavailable
		}
		origins = append(origins, command)
	}
	if err := rows.Err(); err != nil {
		return nil, attemptFailure(ctx, err)
	}
	return origins, nil
}

const queuedResetPayloadCandidateSQL = `SELECT d.effect_id,d.binding_aad,d.envelope_key_id,d.ciphertext
 FROM identity.delivery_intents d
 WHERE d.deployment=$1 AND d.tenant_id=$2 AND d.command_id=$3
 AND d.command_purpose='identity.password.reset-request' AND d.effect_index=0
 AND d.state IN ('planned','retry-wait') AND d.ciphertext IS NOT NULL AND d.envelope_key_id IS NOT NULL
 AND EXISTS (SELECT 1 FROM identity.commands c WHERE c.tenant_id=d.tenant_id AND c.purpose=d.command_purpose
 AND c.command_id=d.command_id AND c.state='committed')
 FOR UPDATE OF d`

func (s *UserAnonymizePayloadCleaner) lockedResetPayload(ctx context.Context, tx pgx.Tx, tenant identity.TenantID, original identity.CommandID) (payloadBinding, bool, error) {
	var zero payloadBinding
	commandKey, err := base64.RawURLEncoding.DecodeString(string(original))
	if err != nil || len(commandKey) != 16 {
		return zero, false, delivery.ErrUnavailable
	}
	const effectIndex = 0
	effectID := deliveryEffectID(s.custody.deployment, identity.CommandBinding{TenantID: tenant, CommandID: original}, effectIndex)
	var effect string
	var aad []byte
	envelope := kernel.DeliveryEnvelope{EffectIndex: effectIndex}
	err = tx.QueryRow(ctx, queuedResetPayloadCandidateSQL, s.custody.deployment, string(tenant), commandKey).Scan(&effect, &aad, &envelope.KeyID, &envelope.Ciphertext)
	defer clear(envelope.Ciphertext)
	if errors.Is(err, pgx.ErrNoRows) {
		return zero, false, nil
	}
	if err != nil {
		return zero, false, attemptFailure(ctx, err)
	}
	b, err := s.custody.codec.restore(aad, envelope)
	if err != nil || !matchesResetPayloadOwner(b, s.custody.deployment, tenant, original, effect) || effect != effectID {
		return zero, false, delivery.ErrUnavailable
	}
	return b, true, nil
}

func matchesResetPayloadOwner(b payloadBinding, deployment string, tenant identity.TenantID, original identity.CommandID, effect string) bool {
	const operation = "identity.password.reset-request"
	return b.Deployment == deployment && b.Command.TenantID == tenant && b.Command.CommandID == original &&
		b.Command.OperationID == operation && b.Command.UserID == "" && b.Command.AnonymousFlowID != "" &&
		b.Intent.SubjectID == b.Command.AnonymousFlowID && b.Intent.Purpose == operation &&
		b.Intent.EffectID == effect && b.Intent.EffectIndex == 0 && !b.NoOpEquivalent
}
