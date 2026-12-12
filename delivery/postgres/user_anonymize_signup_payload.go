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

// EraseQueuedSignup retires at most one original email verification payload
// from committed native email/password signup, for the exact admitted account
// and generation. Install password registration, delivery worker/state and
// protected audit storage before use. A live hold causes no changes. Erasure
// stops retries and preserves the original signup and replay evidence. No
// provider is called; in-flight deliveries and other signup kinds are outside
// this operation. Retry the same scope after an unknown commit.
func (s *UserAnonymizePayloadCleaner) EraseQueuedSignup(ctx context.Context, scope kernel.UserAnonymizeCascadeScope) (UserAnonymizePayloadResult, error) {
	result, err := s.eraseAdmittedPayloads(ctx, scope, s.lockedSignupPayload, s.eraseQueuedPayload)
	return UserAnonymizePayloadResult{Erased: result.erased, Held: result.held}, err
}

// Native password signup records at most one registration for an account and
// prepares one email verification effect at index zero. Correlate that retained
// original command, never the anonymous delivery subject text or mailbox. Keep
// the locked point lookup dependent on the unique owner so deployment skew
// cannot make the delivery relation drive a tenant-wide join.
const queuedSignupPayloadCandidateSQL = `WITH original AS MATERIALIZED (
 SELECT tenant_id,purpose,command_id FROM identity.registration_bindings
 WHERE tenant_id=$2 AND user_id=$3 AND purpose='identity.password.signup'
 )
 SELECT i.effect_id,r.command_id,i.binding_aad,i.envelope_key_id,i.ciphertext
 FROM original r JOIN LATERAL (
 SELECT d.effect_id,d.binding_aad,d.envelope_key_id,d.ciphertext FROM identity.delivery_intents d
 WHERE d.deployment=$1 AND d.tenant_id=r.tenant_id AND d.command_purpose=r.purpose AND d.command_id=r.command_id
 AND d.effect_index=0 AND d.state IN ('planned','retry-wait') AND d.ciphertext IS NOT NULL AND d.envelope_key_id IS NOT NULL
 AND EXISTS (SELECT 1 FROM identity.commands c WHERE c.tenant_id=r.tenant_id AND c.purpose=r.purpose
 AND c.command_id=r.command_id AND c.state='committed')
 LIMIT 1 FOR UPDATE OF d
 ) i ON true`

func (s *UserAnonymizePayloadCleaner) lockedSignupPayload(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope) ([]payloadBinding, bool, error) {
	return s.lockedOriginalSignupPayload(ctx, tx, scope, queuedSignupPayloadCandidateSQL)
}

func (s *UserAnonymizePayloadCleaner) lockedOriginalSignupPayload(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope, candidateSQL string) ([]payloadBinding, bool, error) {
	var effect string
	var commandKey, aad []byte
	var envelope kernel.DeliveryEnvelope
	err := tx.QueryRow(ctx, candidateSQL, s.custody.deployment, string(scope.TenantID), string(scope.UserID)).Scan(&effect, &commandKey, &aad, &envelope.KeyID, &envelope.Ciphertext)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, false, nil
	}
	defer clear(envelope.Ciphertext)
	if err != nil {
		return nil, false, attemptFailure(ctx, err)
	}
	if len(commandKey) != 16 {
		return nil, false, delivery.ErrUnavailable
	}
	command := identity.CommandID(base64.RawURLEncoding.EncodeToString(commandKey))
	binding, err := s.custody.codec.restore(aad, envelope)
	if err != nil || !matchesSignupPayloadOwner(binding, s.custody.deployment, scope.TenantID, command, effect) {
		return nil, false, delivery.ErrUnavailable
	}
	return []payloadBinding{binding}, false, nil
}

func matchesSignupPayloadOwner(b payloadBinding, deployment string, tenant identity.TenantID, command identity.CommandID, effect string) bool {
	return b.Deployment == deployment && b.Command.TenantID == tenant && b.Command.CommandID == command &&
		b.Command.OperationID == "identity.password.signup" && b.Command.UserID == "" && b.Command.AnonymousFlowID != "" &&
		b.Intent.SubjectID == b.Command.AnonymousFlowID && b.Intent.Purpose == "identity.email.verification-request" &&
		b.Intent.EffectID == effect && b.Intent.EffectIndex == 0 && !b.NoOpEquivalent
}
