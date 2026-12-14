package postgres

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

var _ kernel.OAuthReauthenticationPreparationRefusalContributor = (*reauthenticationPhase)(nil)

const reauthenticationRefusalPrefix = "identity-oauth-reauthentication-refusal-v1\x00"

// Only the published edge's coherent Refused result produces this closed
// variant. It retains no provider response, proof, token or signing material.
// The prefix distinguishes it from unchanged successful preparation; the
// encrypted schema and original output AAD authenticate that distinction.
type reauthenticationRefusal struct {
	Schema     uint8
	Generation uint64
	Input      [32]byte
}

func (p *reauthenticationPhase) sealReauthenticationRefusal(ctx context.Context, original identity.Command, generation uint64) ([]byte, error) {
	if original != p.original || p.ValidateFeaturePreparation(original, kernel.CommandPlan{}) != nil {
		return nil, identity.ForbiddenError{}
	}
	aad, err := p.outputAAD(generation)
	if err != nil {
		return nil, err
	}
	spec, _ := original.OAuthReauthenticationFeature()
	frame, err := json.Marshal(spec)
	if err != nil {
		return nil, err
	}
	digest := sha256.Sum256(frame)
	clear(frame)
	wire, err := p.service.seal(ctx, aad, reauthenticationRefusal{Schema: 1, Generation: generation, Input: digest})
	if err != nil {
		return nil, err
	}
	return append([]byte(reauthenticationRefusalPrefix), wire...), nil
}

// RestoreOAuthReauthenticationPreparationRefusal authenticates only the exact
// original callback/session/provider/capability generation's definitive refusal.
// It performs no IO, freshness renewal, proof restoration or exchange. Historical
// Recover does not use this original-input decoder or need callback secrets.
func (p *reauthenticationPhase) RestoreOAuthReauthenticationPreparationRefusal(ctx context.Context, original identity.Command, generation uint64, wire []byte) (bool, error) {
	if !bytes.HasPrefix(wire, []byte(reauthenticationRefusalPrefix)) {
		return false, nil
	}
	if ctx == nil || p == nil || p.service == nil || original != p.original || p.ValidateFeaturePreparation(original, kernel.CommandPlan{}) != nil || len(wire) > 8192 {
		return false, identity.ForbiddenError{}
	}
	aad, err := p.outputAAD(generation)
	if err != nil {
		return false, err
	}
	var refusal reauthenticationRefusal
	if err := p.service.open(ctx, aad, wire[len(reauthenticationRefusalPrefix):], 4096, &refusal); err != nil {
		return false, err
	}
	spec, _ := original.OAuthReauthenticationFeature()
	frame, err := json.Marshal(spec)
	if err != nil {
		return false, err
	}
	digest := sha256.Sum256(frame)
	clear(frame)
	if refusal.Schema != 1 || refusal.Generation != generation || refusal.Input != digest {
		return false, identity.ForbiddenError{}
	}
	return true, nil
}

// CleanupOAuthReauthenticationPreparationRefusal borrows only the original
// coordinator's fenced Work to erase spent PKCE/state custody. It cannot issue
// a proof, mutate the source session or create a provider credential.
func (p *reauthenticationPhase) CleanupOAuthReauthenticationPreparationRefusal(ctx context.Context, w kernel.Work) error {
	if p == nil || p.service == nil {
		return identity.ForbiddenError{}
	}
	binding, feature, lifecycle, err := w.FeatureScope(p)
	if err != nil || binding != p.binding() || feature != p.registration() || lifecycle != (kernel.LifecyclePlan{EventType: "oauth.reauthenticated.v1", AfterVersion: 1}) {
		return identity.ForbiddenError{}
	}
	if err := p.requireTransaction(ctx, w, 1); err != nil {
		return err
	}
	return p.eraseOriginalTransactionSecrets(ctx, w)
}

func (p *reauthenticationPhase) eraseOriginalTransactionSecrets(ctx context.Context, w kernel.Work) error {
	start := p.flow.binding.Input.binding()
	n, err := w.Exec(ctx, `UPDATE `+rpQuotedSchema(p.service.config.Schema)+`.transactions SET version=2,secrets_erased_at=clock_timestamp(),pkce_ciphertext=NULL,state_proof_ciphertext=NULL WHERE tenant_id=$1 AND transaction_id=$2 AND operation='identity.oauth.reauthentication-start' AND version=1 AND secrets_erased_at IS NULL`, string(start.TenantID), start.RecordID)
	if err != nil {
		return err
	}
	if n != 1 {
		return identity.ForbiddenError{}
	}
	return nil
}
