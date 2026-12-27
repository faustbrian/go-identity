package postgres

import (
	"context"
	"strings"

	identity "github.com/faustbrian/go-identity"

	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/jackc/pgx/v5"
)

// userAnonymizeDeliveryStorage records which payload attribution owner tables
// are installed. An absent owner table attributes no payload of its kind to
// the user. Eraser indexes are not consulted: a payload an eraser cannot yet
// select still counts, so the consumer stays pending instead of claiming
// erasure it has not done.
type userAnonymizeDeliveryStorage struct {
	registrations, capabilities bool
}

const userAnonymizeDeliveryStorageSQL = `SELECT pg_catalog.to_regclass('identity.registration_bindings') IS NOT NULL,
 pg_catalog.to_regclass('public.capability_identity_one_use') IS NOT NULL`

// Each predicate names one attribution its eraser uses, but matches every
// state: a submitted or unknown message keeps its ciphertext until the
// expired erasers can remove it, and an in-flight one until it settles.

// The account-bound attribution of EraseQueued and EraseExpiredUncertain.
const userAnonymizeDeliveryResidualAccountSQL = `EXISTS (SELECT 1 FROM identity.delivery_intents d
 WHERE d.deployment=$1 AND d.tenant_id=$2 AND identity.delivery_binding_user(d.binding_aad) COLLATE "C"=$3::identity.directory_id
 AND identity.delivery_binding_user(d.binding_aad) IS NOT NULL AND d.ciphertext IS NOT NULL)`

// The native email/password signup attribution of EraseQueuedSignup and
// EraseExpiredUncertainSignup: the account's registration command.
const userAnonymizeDeliveryResidualSignupSQL = `EXISTS (SELECT 1 FROM identity.registration_bindings r
 JOIN identity.delivery_intents d ON d.deployment=$1 AND d.tenant_id=r.tenant_id AND d.command_purpose=r.purpose AND d.command_id=r.command_id
 WHERE r.tenant_id=$2 AND r.user_id=$3 AND r.purpose='identity.password.signup' AND d.effect_index=0 AND d.ciphertext IS NOT NULL)`

// The capability reset-origin attribution of EraseQueuedEmailReset and
// EraseExpiredUncertainEmailReset.
const userAnonymizeDeliveryResidualResetSQL = `EXISTS (SELECT 1 FROM public.capability_identity_one_use o
 JOIN identity.delivery_intents d ON d.deployment=$1 AND d.tenant_id=o.tenant_id AND d.command_id=` + originCommandKeySQL + `
 WHERE o.tenant_id=$2 AND o.subject_id=$3 AND o.purpose='identity.password.reset-complete' AND o.origin_command_id IS NOT NULL
 AND d.command_purpose='identity.password.reset-request' AND d.effect_index=0 AND d.ciphertext IS NOT NULL)`

// originCommandKeySQL turns a retained Capability origin's base64url command
// ID into the delivery intent's 16-byte command key.
const originCommandKeySQL = `decode(translate(o.origin_command_id,'-_','+/')||'==','base64')`

// Magic-link payloads are classified like EraseQueuedMagicLink and
// EraseExpiredUncertainMagicLink classify them (magicLinkRemains): only a
// message issued to the existing account remains; prospective and
// unclassified historical recipients are retained by those erasers and do
// not hold the consumer.
const userAnonymizeDeliveryMagicLinkOriginsPresentSQL = `SELECT EXISTS (SELECT 1 FROM public.capability_identity_one_use
 WHERE tenant_id=$1 AND subject_id=$2 AND purpose='identity.magic-link.consume' AND origin_command_id IS NOT NULL)`

// The origin columns and order of queuedMagicLinkOriginsSQL, limited to
// origins whose effect-zero message still holds ciphertext in any state, so
// only those are classified.
const userAnonymizeDeliveryMagicLinkCandidatesSQL = `SELECT o.origin_command_id,o.origin_fingerprint,o.origin_generation::text,
 o.capability_id,o.replay_digest,o.replay_key_version,o.proof_fingerprint,o.expires_at,o.max_uses,d.effect_id
 FROM public.capability_identity_one_use o
 JOIN identity.delivery_intents d ON d.deployment=$1 AND d.tenant_id=o.tenant_id AND d.command_id=` + originCommandKeySQL + `
 AND d.command_purpose='identity.magic-link.request' AND d.effect_index=0 AND d.ciphertext IS NOT NULL
 WHERE o.tenant_id=$2 AND o.subject_id=$3 AND o.purpose='identity.magic-link.consume'
 AND o.subject_id IS NOT NULL AND o.origin_command_id IS NOT NULL AND o.origin_command_id>$4
 ORDER BY o.origin_command_id LIMIT $5`

// residualSQL builds one statement reporting whether any installed
// attribution still has an intent with ciphertext.
func (s userAnonymizeDeliveryStorage) residualSQL() string {
	checks := []string{userAnonymizeDeliveryResidualAccountSQL}
	if s.registrations {
		checks = append(checks, userAnonymizeDeliveryResidualSignupSQL)
	}
	if s.capabilities {
		checks = append(checks, userAnonymizeDeliveryResidualResetSQL)
	}
	return "SELECT " + strings.Join(checks, " OR ")
}

// remains reports whether a payload attributable to the scope's user still
// holds ciphertext, in the transaction that would record the acknowledgement.
func (s *UserAnonymizeDeliveryCompletion) remains(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope) (bool, error) {
	var storage userAnonymizeDeliveryStorage
	if err := tx.QueryRow(ctx, userAnonymizeDeliveryStorageSQL).Scan(&storage.registrations, &storage.capabilities); err != nil {
		return false, userAnonymizeDeliveryCompletionFailure(ctx)
	}
	var remaining bool
	if err := tx.QueryRow(ctx, storage.residualSQL(), s.deployment, string(scope.TenantID), string(scope.UserID)).Scan(&remaining); err != nil {
		return false, userAnonymizeDeliveryCompletionFailure(ctx)
	}
	if remaining || !storage.capabilities {
		return remaining, nil
	}
	return s.magicLinkRemains(ctx, tx, scope)
}

// magicLinkRemains pages the user's magic-link origins and reports whether a
// message issued to the existing account still holds ciphertext. Without the
// origin index the erasers cannot select any magic-link message, so a user
// with origins stays pending.
func (s *UserAnonymizeDeliveryCompletion) magicLinkRemains(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope) (bool, error) {
	var ready, present bool
	if err := tx.QueryRow(ctx, queuedMagicLinkOriginIndexReadySQL).Scan(&ready); err != nil {
		return false, userAnonymizeDeliveryCompletionFailure(ctx)
	}
	if !ready {
		if err := tx.QueryRow(ctx, userAnonymizeDeliveryMagicLinkOriginsPresentSQL, string(scope.TenantID), string(scope.UserID)).Scan(&present); err != nil {
			return false, userAnonymizeDeliveryCompletionFailure(ctx)
		}
		return present, nil
	}
	const window = 16
	var after identity.CommandID
	for {
		candidates, err := s.magicLinkCandidates(ctx, tx, scope, after, window+1)
		if err != nil {
			return false, err
		}
		more := len(candidates) > window
		if more {
			candidates = candidates[:window]
		}
		for _, origin := range candidates {
			class, err := kernel.ReadMagicLinkDeliveryRecipientClass(ctx, tx, origin)
			if err != nil {
				return false, identity.UnavailableError{}
			}
			switch class {
			case kernel.MagicLinkRecipientClassExisting:
				return true, nil
			case kernel.MagicLinkRecipientClassProspective, kernel.MagicLinkRecipientClassUnspecified:
			default:
				return false, identity.UnavailableError{}
			}
			after = origin.CommandID
		}
		if !more {
			return false, nil
		}
	}
}

// magicLinkCandidates reads one window of origins whose message still holds
// ciphertext, each bound to the effect ID the erasers derive.
func (s *UserAnonymizeDeliveryCompletion) magicLinkCandidates(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope, after identity.CommandID, fetch int32) ([]kernel.MagicLinkDeliveryOrigin, error) {
	rows, err := tx.Query(ctx, userAnonymizeDeliveryMagicLinkCandidatesSQL, s.deployment, string(scope.TenantID), string(scope.UserID), string(after), fetch)
	if err != nil {
		return nil, userAnonymizeDeliveryCompletionFailure(ctx)
	}
	defer rows.Close()
	var candidates []kernel.MagicLinkDeliveryOrigin
	for rows.Next() {
		var effect string
		origin, err := scanMagicLinkOrigin(ctx, rows.Scan, scope, &effect)
		if err != nil {
			return nil, userAnonymizeDeliveryCompletionFailure(ctx)
		}
		origin.EffectID = deliveryEffectID(s.deployment, identity.CommandBinding{TenantID: origin.TenantID, CommandID: origin.CommandID}, 0)
		if effect != origin.EffectID {
			return nil, identity.UnavailableError{}
		}
		candidates = append(candidates, origin)
	}
	if rows.Err() != nil {
		return nil, userAnonymizeDeliveryCompletionFailure(ctx)
	}
	return candidates, nil
}
