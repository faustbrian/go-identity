package postgres

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/risk"
)

// RiskCurrentPolicy is an immutable observation from the actual native owner,
// not a lease, bearer, mutation permission or lasting currentness proof. It
// carries only copied non-secret metadata; it retains no issuer, key or pool.
// Each use requiring current authority must obtain a fresh owner observation
// and perform the selected native phase's original-Work primary check.
type RiskCurrentPolicy struct {
	tenant                                 identity.TenantID
	policyID                               identity.SubjectID
	binding                                risk.PolicyBinding
	revision, generation, authorityVersion uint64
	keyReference                           string
	keyGeneration                          uint32
}

// Valid reports an issued observation, not its continued currentness.
func (s RiskCurrentPolicy) Valid() bool {
	return s.tenant != "" && s.policyID != "" && s.binding.Valid() && s.revision > 0 && s.generation > 0 && s.authorityVersion > 0 && s.keyReference != "" && s.keyGeneration > 0
}

// TenantID is the actual provisioned tenant, or empty for zero.
func (s RiskCurrentPolicy) TenantID() identity.TenantID { return s.tenant }

// RiskPolicyID is the opaque native policy aggregate, not a key locator.
func (s RiskCurrentPolicy) RiskPolicyID() identity.SubjectID { return s.policyID }

// Binding identifies the concrete selected immutable core policy.
func (s RiskCurrentPolicy) Binding() risk.PolicyBinding { return s.binding }

// Revision is the observed native aggregate revision.
func (s RiskCurrentPolicy) Revision() uint64 { return s.revision }

// Generation is the observed native policy generation, not a counter epoch.
func (s RiskCurrentPolicy) Generation() uint64 { return s.generation }

// AuthorityVersion is the freshly read existing service authority epoch.
func (s RiskCurrentPolicy) AuthorityVersion() uint64 { return s.authorityVersion }

// DigestKeyReference is the unchanged non-secret startup linkage-key reference.
func (s RiskCurrentPolicy) DigestKeyReference() string { return s.keyReference }

// DigestKeyGeneration is the unchanged existing linkage-key version, not bytes.
func (s RiskCurrentPolicy) DigestKeyGeneration() uint32 { return s.keyGeneration }

// CurrentPolicy reads actual primary selection after current service policy and
// epoch admission. Only the exact constructor's concrete Current/Next policies
// are recognized. Missing, foreign or unavailable primary state fails closed.
// No command/event, callback, secret export, lease or validity interval is made.
func (e *RiskPolicyChangeExecutor) CurrentPolicy(ctx context.Context) (RiskCurrentPolicy, error) {
	if ctx == nil || e == nil || e.coordinator == nil {
		return RiskCurrentPolicy{}, risk.ErrInvalidEvidenceExecution
	}
	ctx, cancel := context.WithTimeout(ctx, e.timeout)
	defer cancel()
	if err := e.authorizeCurrent(ctx); err != nil {
		return RiskCurrentPolicy{}, err
	}
	actor, err := e.actor.Get(ctx, e.actorScope())
	if err != nil {
		return RiskCurrentPolicy{}, err
	}
	state, err := e.authority.poolState(ctx, e.pool)
	if err != nil {
		return RiskCurrentPolicy{}, err
	}
	cfg := e.authority.config
	for _, policy := range []risk.Policy{cfg.Current, cfg.Next} {
		selection, err := e.authority.SelectPolicy(policy)
		if err == nil && selection.matches(state) {
			return RiskCurrentPolicy{tenant: cfg.TenantID, policyID: cfg.RiskPolicyID, binding: policy.Binding(), revision: state.revision, generation: state.generation, authorityVersion: actor.Version, keyReference: cfg.DigestKeyReference, keyGeneration: cfg.DigestKeyGeneration}, nil
		}
	}
	return RiskCurrentPolicy{}, risk.ErrEvidenceUnavailable
}
