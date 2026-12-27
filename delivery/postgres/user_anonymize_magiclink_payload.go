package postgres

import (
	"context"
	"encoding/base64"
	"errors"
	"math"
	"strconv"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/delivery"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/jackc/pgx/v5"
)

// UserAnonymizeMagicLinkPayloadResult reports one committed window of original
// magic-link delivery custody. Unclassified counts still-queued historical
// messages for which the original recipient class cannot be proved. The result
// does not acknowledge the delivery consumer, even when More is false.
type UserAnonymizeMagicLinkPayloadResult struct {
	Erased, Unclassified int
	NextAfter            identity.CommandID
	More, Held           bool
}

// EraseQueuedMagicLink retires queued messages originally issued for the exact
// admitted existing account. Install Capability's optional magic-link origin
// index and the normal delivery and protected audit schemas first. Pass an
// empty after for the first window and NextAfter when More is true; limit bounds
// the inspected origins to 1..16. Holds make no changes. On error, retry the
// same scope and cursor. Prospective and unclassified messages are not erased;
// the operation preserves original grants, command history and in-flight work.
func (s *UserAnonymizePayloadCleaner) EraseQueuedMagicLink(ctx context.Context, scope kernel.UserAnonymizeCascadeScope, after identity.CommandID, limit int) (UserAnonymizeMagicLinkPayloadResult, error) {
	return s.eraseMagicLinkPayloadWindow(ctx, scope, after, limit, s.lockedMagicLinkPayload, s.eraseQueuedPayload)
}

func (s *UserAnonymizePayloadCleaner) eraseMagicLinkPayloadWindow(ctx context.Context, scope kernel.UserAnonymizeCascadeScope, after identity.CommandID, limit int,
	lockedPayload func(context.Context, pgx.Tx, identity.TenantID, identity.CommandID) (payloadBinding, bool, error),
	erase func(context.Context, pgx.Tx, payloadBinding) error,
) (UserAnonymizeMagicLinkPayloadResult, error) {
	var page UserAnonymizeMagicLinkPayloadResult
	if limit < 1 || limit > 16 {
		return page, delivery.ErrInvalidInput
	}
	if after != "" {
		if _, err := identity.ParseCommandID(string(after)); err != nil {
			return page, delivery.ErrInvalidInput
		}
	}
	result, err := s.eraseAdmittedPayloads(ctx, scope, func(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope) ([]payloadBinding, bool, error) {
		origins, err := queuedMagicLinkOrigins(ctx, tx, scope, after, int32(limit+1))
		if err != nil {
			return nil, false, err
		}
		page.More = len(origins) > limit
		if page.More {
			origins = origins[:limit]
		}
		batch := make([]payloadBinding, 0, len(origins))
		for _, origin := range origins {
			if origin.CommandID == page.NextAfter {
				return nil, false, delivery.ErrUnavailable
			}
			binding, found, err := lockedPayload(ctx, tx, origin.TenantID, origin.CommandID)
			if err != nil {
				return nil, false, err
			}
			if found {
				origin.EffectID = binding.Intent.EffectID
				class, err := kernel.ReadMagicLinkDeliveryRecipientClass(ctx, tx, origin)
				if err != nil {
					return nil, false, err
				}
				switch class {
				case kernel.MagicLinkRecipientClassExisting:
					batch = append(batch, binding)
				case kernel.MagicLinkRecipientClassUnspecified:
					page.Unclassified++
				case kernel.MagicLinkRecipientClassProspective:
				default:
					return nil, false, delivery.ErrUnavailable
				}
			}
			page.NextAfter = origin.CommandID
		}
		return batch, page.More, nil
	}, erase)
	if err != nil {
		return UserAnonymizeMagicLinkPayloadResult{}, err
	}
	page.Erased, page.Held = result.erased, result.held
	return page, nil
}

const queuedMagicLinkOriginIndexReadySQL = `SELECT EXISTS (
 SELECT 1 FROM pg_catalog.pg_index i
 WHERE i.indexrelid=pg_catalog.to_regclass('public.capability_magic_link_delivery_origins')
 AND i.indrelid=pg_catalog.to_regclass('public.capability_identity_one_use')
 AND i.indisvalid AND i.indisready AND i.indislive
)`

const queuedMagicLinkOriginsSQL = `SELECT origin_command_id,origin_fingerprint,origin_generation::text,
 capability_id,replay_digest,replay_key_version,proof_fingerprint,expires_at,max_uses
 FROM public.capability_identity_one_use
 WHERE tenant_id=$1 AND subject_id=$2 AND purpose='identity.magic-link.consume'
 AND subject_id IS NOT NULL AND origin_command_id IS NOT NULL AND origin_command_id>$3
 ORDER BY origin_command_id LIMIT $4`

func queuedMagicLinkOrigins(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope, after identity.CommandID, fetch int32) ([]kernel.MagicLinkDeliveryOrigin, error) {
	var ready bool
	if err := tx.QueryRow(ctx, queuedMagicLinkOriginIndexReadySQL).Scan(&ready); err != nil {
		return nil, attemptFailure(ctx, err)
	}
	if !ready {
		return nil, delivery.ErrUnavailable
	}
	rows, err := tx.Query(ctx, queuedMagicLinkOriginsSQL, string(scope.TenantID), string(scope.UserID), string(after), fetch)
	if err != nil {
		return nil, attemptFailure(ctx, err)
	}
	defer rows.Close()
	var origins []kernel.MagicLinkDeliveryOrigin
	for rows.Next() {
		origin, err := scanMagicLinkOrigin(ctx, rows.Scan, scope)
		if err != nil {
			return nil, err
		}
		origins = append(origins, origin)
	}
	if err := rows.Err(); err != nil {
		return nil, attemptFailure(ctx, err)
	}
	return origins, nil
}

// scanMagicLinkOrigin reads one retained Capability magic-link origin, in the
// column order of queuedMagicLinkOriginsSQL, then any extra destinations.
func scanMagicLinkOrigin(ctx context.Context, scan func(...any) error, scope kernel.UserAnonymizeCascadeScope, extra ...any) (kernel.MagicLinkDeliveryOrigin, error) {
	origin := kernel.MagicLinkDeliveryOrigin{TenantID: scope.TenantID, UserID: scope.UserID}
	origin.Grant.Purpose = "identity.magic-link.consume"
	var command, generation string
	var fingerprint, replay, proof []byte
	var replayKey int64
	var maxUses int32
	destinations := append([]any{&command, &fingerprint, &generation, &origin.Grant.CapabilityID, &replay, &replayKey, &proof, &origin.Grant.ExpiresAt, &maxUses}, extra...)
	if err := scan(destinations...); err != nil {
		return origin, attemptFailure(ctx, err)
	}
	id, idErr := identity.ParseCommandID(command)
	gen, genErr := strconv.ParseUint(generation, 10, 64)
	if idErr != nil || genErr != nil || gen == 0 || len(fingerprint) != 32 || len(replay) != 32 || len(proof) != 32 || replayKey < 1 || replayKey > math.MaxUint32 || maxUses != 1 {
		return origin, delivery.ErrUnavailable
	}
	origin.CommandID, origin.CommandGeneration = id, gen
	origin.CommandFingerprint = [32]byte(fingerprint)
	origin.Grant.ReplayDigest, origin.Grant.ProofFingerprint = [32]byte(replay), [32]byte(proof)
	origin.Grant.ReplayKeyVersion, origin.Grant.MaxUses = uint32(replayKey), uint32(maxUses)
	return origin, nil
}

const queuedMagicLinkPayloadCandidateSQL = `SELECT binding_aad,envelope_key_id,ciphertext
 FROM identity.delivery_intents
 WHERE deployment=$1 AND tenant_id=$2 AND effect_id=$3 AND command_id=$4
 AND command_purpose='identity.magic-link.request' AND effect_index=0
 AND state IN ('planned','retry-wait') AND ciphertext IS NOT NULL AND envelope_key_id IS NOT NULL
 FOR UPDATE`

func (s *UserAnonymizePayloadCleaner) lockedMagicLinkPayload(ctx context.Context, tx pgx.Tx, tenant identity.TenantID, original identity.CommandID) (payloadBinding, bool, error) {
	return s.lockedOriginalMagicLinkPayload(ctx, tx, tenant, original, queuedMagicLinkPayloadCandidateSQL)
}

func (s *UserAnonymizePayloadCleaner) lockedOriginalMagicLinkPayload(ctx context.Context, tx pgx.Tx, tenant identity.TenantID, original identity.CommandID, candidateSQL string) (payloadBinding, bool, error) {
	var zero payloadBinding
	command, err := base64.RawURLEncoding.Strict().DecodeString(string(original))
	if err != nil || len(command) != 16 {
		return zero, false, delivery.ErrUnavailable
	}
	deployment := s.custody.deployment
	effect := deliveryEffectID(deployment, identity.CommandBinding{TenantID: tenant, CommandID: original}, 0)
	var aad []byte
	var envelope kernel.DeliveryEnvelope
	err = tx.QueryRow(ctx, candidateSQL, deployment, string(tenant), effect, command).Scan(&aad, &envelope.KeyID, &envelope.Ciphertext)
	defer clear(envelope.Ciphertext)
	if errors.Is(err, pgx.ErrNoRows) {
		return zero, false, nil
	}
	if err != nil {
		return zero, false, attemptFailure(ctx, err)
	}
	b, err := s.custody.codec.restore(aad, envelope)
	const purpose = "identity.magic-link.request"
	if err != nil || b.Deployment != deployment || b.Command.TenantID != tenant || b.Command.CommandID != original ||
		b.Command.UserID != "" || b.Command.AnonymousFlowID == "" || b.Command.OperationID != purpose ||
		b.Intent.SubjectID != b.Command.AnonymousFlowID || b.Intent.Purpose != purpose ||
		b.Intent.EffectID != effect || b.Intent.EffectIndex != 0 || b.NoOpEquivalent {
		return zero, false, delivery.ErrUnavailable
	}
	return b, true, nil
}
