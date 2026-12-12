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

// EraseExpiredUncertainEmailReset erases expired submitted or outcome-unknown
// native email/password-reset message payloads for the exact admitted account
// and generation. It uses the same retained Capability password-reset origin
// index as EraseQueuedEmailReset; install that index and native delivery
// state/audit schemas first. No additional expiry index is needed for these
// command/effect point lookups. Pass an empty after to begin, then use NextAfter
// while More is true; limit bounds the window to 1..16 origins, not due payloads.
// Hold leaves the input window unchanged. On error, retry the same scope and
// cursor. An empty due window does not acknowledge the delivery consumer or
// settle in-flight work: unexpired uncertainty, original command/grant results,
// provider outcomes, lease generations and reconciliation custody are retained.
// No provider is contacted.
func (s *UserAnonymizePayloadCleaner) EraseExpiredUncertainEmailReset(ctx context.Context, scope kernel.UserAnonymizeCascadeScope, after identity.CommandID, limit int) (UserAnonymizeResetPayloadResult, error) {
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
			if origin == page.NextAfter {
				continue
			}
			binding, found, err := s.lockedExpiredResetPayload(ctx, tx, scope.TenantID, origin)
			if err != nil {
				return nil, false, err
			}
			if found {
				batch = append(batch, binding)
			}
			page.NextAfter = origin
		}
		return batch, page.More, nil
	}, s.eraseExpiredPayload)
	if err != nil {
		return UserAnonymizeResetPayloadResult{}, err
	}
	page.Erased, page.Held = result.erased, result.held
	return page, nil
}

// As in queued reset cleanup, anonymous labels are not account ownership.
// queuedResetOrigins supplies the native recipient-account link; this lookup
// locks its committed command's one original effect before authenticating it.
const expiredResetPayloadCandidateSQL = `SELECT d.effect_id,d.binding_aad,d.envelope_key_id,d.ciphertext
 FROM identity.delivery_intents d
 WHERE d.deployment=$1 AND d.tenant_id=$2 AND d.command_id=$3
 AND d.command_purpose='identity.password.reset-request' AND d.effect_index=0
 AND d.state IN ('submitted','outcome-unknown') AND d.expires_at<=statement_timestamp()
 AND d.ciphertext IS NOT NULL AND d.envelope_key_id IS NOT NULL
 AND EXISTS (SELECT 1 FROM identity.commands c WHERE c.tenant_id=d.tenant_id AND c.purpose=d.command_purpose
 AND c.command_id=d.command_id AND c.state='committed')
 FOR UPDATE OF d`

func (s *UserAnonymizePayloadCleaner) lockedExpiredResetPayload(ctx context.Context, tx pgx.Tx, tenant identity.TenantID, original identity.CommandID) (payloadBinding, bool, error) {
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
	err = tx.QueryRow(ctx, expiredResetPayloadCandidateSQL, s.custody.deployment, string(tenant), commandKey).Scan(&effect, &aad, &envelope.KeyID, &envelope.Ciphertext)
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
