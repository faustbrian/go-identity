package postgres

import (
	"context"
	"encoding/base64"
	"encoding/json"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
)

// Original authenticated preparation restores only digest evidence, never
// plaintext token custody. This remains usable after expiry and lookup disposal.
// The coordinator owns the original journal/fingerprint/generation read and its
// locked pending reconciliation; this owner validates its retained native effect.
func (s *BearerIssuer) recoverPhase(ctx context.Context, p *bearerIssuePhase, c *kernel.Coordinator, caller authorization.DecisionContext) (identity.CommandResult, error) {
	ctx, cancel := context.WithTimeout(ctx, s.authorizer.config.Execution.Coordinator.MaximumDuration)
	defer cancel()
	// An acknowledged preparation may fail before ciphertext exists. Only the
	// existing coordinator can observe its live lease or prove preparation-only
	// noncommit; missing output is not itself proof of either outcome.
	receipt, err := c.RecoverFeatureCommand(ctx, p.query(), caller)
	if err != nil || receipt.Outcome != identity.CommitOutcomeCommitted {
		return receipt, err
	}
	wire, generation, err := c.QueryFeaturePreparation(ctx, p.query(), caller, kernel.SessionBearerIssueRegistration(), p)
	if err != nil {
		return identity.CommandResult{}, err
	}
	defer clear(wire)
	aad, err := p.outputContext(generation)
	if err != nil {
		return identity.CommandResult{}, err
	}
	sealed, err := envelope.ParseEnvelope(wire)
	if err != nil {
		return identity.CommandResult{}, session.ErrUnavailable
	}
	plain, err := s.authorizer.config.Envelopes.Decrypt(ctx, envelope.DecryptRequest{Envelope: sealed, Context: aad})
	if err != nil {
		return identity.CommandResult{}, session.ErrUnavailable
	}
	defer clear(plain)
	var output bearerAliasOutput
	if json.Unmarshal(plain, &output) != nil || output.Lookup.KeyVersion == 0 || output.Lookup.Sum == ([32]byte{}) || output.IssuedAt.Before(p.origin.capsule.IssuedAt) || !output.IssuedAt.Before(p.origin.capsule.ExpiresAt) {
		return identity.CommandResult{}, session.ErrUnavailable
	}
	p.lookup, p.issued = output.Lookup, output.IssuedAt.UTC()
	// A terminal coordinator receipt cannot by itself prove this native effect
	// is intact. Compare the authenticated original preparation commitment too;
	// a present, missing or corrupt lookup payload is not recovery authority.
	id, _ := base64.RawURLEncoding.DecodeString(string(p.binding.CommandID))
	row := s.native.pool.Raw().QueryRow(ctx, bearerAliasRecoverySQL(s.native.schema), string(p.binding.TenantID), id, p.binding.OperationID)
	if err := p.checkEffectRow(row); err != nil {
		return identity.CommandResult{}, session.ErrUnavailable
	}
	return receipt, nil
}
