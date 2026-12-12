package postgres

import (
	"context"

	"github.com/faustbrian/go-identity/delivery"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/jackc/pgx/v5"
)

// EraseExpiredUncertainSignup erases at most one expired submitted or
// outcome-unknown email-verification message from the admitted account's
// original native email/password signup. Install native password registration,
// delivery state and protected audit storage first. It reuses their exact
// registration/command/effect keys; no additional expiry index is needed.
// A live hold causes no changes. No provider is contacted, consumer is
// acknowledged, or provider outcome is invented. Unexpired uncertainty, retry
// generation, reconciliation custody and the original signup request/results
// remain intact. Retry the same scope after an unknown commit.
func (s *UserAnonymizePayloadCleaner) EraseExpiredUncertainSignup(ctx context.Context, scope kernel.UserAnonymizeCascadeScope) (UserAnonymizeExpiredPayloadResult, error) {
	result, err := s.eraseAdmittedPayloads(ctx, scope, s.lockedExpiredSignupPayload, s.eraseExpiredPayload)
	return UserAnonymizeExpiredPayloadResult{Erased: result.erased, Held: result.held}, err
}

// Anonymous flow labels are not account ownership. The original registration
// uniquely selects the signup command; only that committed command's effect
// zero can carry the original verification message.
const expiredSignupPayloadCandidateSQL = `WITH original AS MATERIALIZED (
 SELECT tenant_id,purpose,command_id FROM identity.registration_bindings
 WHERE tenant_id=$2 AND user_id=$3 AND purpose='identity.password.signup'
 )
 SELECT i.effect_id,r.command_id,i.binding_aad,i.envelope_key_id,i.ciphertext
 FROM original r JOIN LATERAL (
 SELECT d.effect_id,d.binding_aad,d.envelope_key_id,d.ciphertext FROM identity.delivery_intents d
 WHERE d.deployment=$1 AND d.tenant_id=r.tenant_id AND d.command_purpose=r.purpose AND d.command_id=r.command_id
 AND d.effect_index=0 AND d.state IN ('submitted','outcome-unknown') AND d.expires_at<=statement_timestamp()
 AND d.ciphertext IS NOT NULL AND d.envelope_key_id IS NOT NULL
 AND EXISTS (SELECT 1 FROM identity.commands c WHERE c.tenant_id=r.tenant_id AND c.purpose=r.purpose
 AND c.command_id=r.command_id AND c.state='committed')
 LIMIT 1 FOR UPDATE OF d
 ) i ON true`

func (s *UserAnonymizePayloadCleaner) lockedExpiredSignupPayload(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope) ([]payloadBinding, bool, error) {
	batch, more, err := s.lockedOriginalSignupPayload(ctx, tx, scope, expiredSignupPayloadCandidateSQL)
	if err != nil {
		return nil, false, err
	}
	if len(batch) != 0 {
		binding := batch[0]
		if binding.Intent.EffectID != deliveryEffectID(s.custody.deployment, binding.Command, 0) {
			return nil, false, delivery.ErrUnavailable
		}
	}
	return batch, more, nil
}
