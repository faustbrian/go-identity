package postgres

import (
	"context"
	"slices"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/risk"
	database "github.com/faustbrian/go-postgres"
)

func (r *Repository) selectManagedPolicy(selection *RiskPolicySelection) error {
	if selection == nil {
		return nil
	}
	if !selection.Valid() || selection.owner.schema != r.schema || selection.Binding().Version() != r.policy ||
		!slices.Equal(r.keys, selection.owner.config.EvidenceKeys) || len(r.captcha) != 0 || r.lockoutMutation != nil {
		return risk.ErrInvalidPolicy
	}
	if r.counters != nil && r.counters.Policy.Binding() != selection.Binding() {
		return risk.ErrInvalidPolicy
	}
	if r.useCounters != nil && r.useCounters.config.Policy.Binding() != selection.Binding() {
		return risk.ErrInvalidPolicy
	}
	if r.useIssuer != nil && (r.useIssuer.PolicyBinding() != selection.Binding() || r.useIssuer.EvidenceKeyVersion() != selection.owner.config.DigestKeyGeneration) {
		return risk.ErrInvalidPolicy
	}
	copy := *selection
	r.managedPolicy = &copy
	return nil
}

func (s RiskPolicySelection) matches(state riskPolicyState) bool {
	binding := s.Binding()
	return s.Valid() && state.generation == s.generation && state.version == binding.Version() && state.settings == binding.Digest()
}

// Every selected mutation/use phase holds a shared primary selection lock until
// its original transaction ends. The policy CAS needs an exclusive lock on the
// same row; stale in-process copies cannot race it into usable evidence.
func (r *Repository) requireManagedPolicy(ctx context.Context, w policyQueryWork, tenant string) error {
	if r.managedPolicy == nil {
		return nil
	}
	s := r.managedPolicy
	if tenant != string(s.owner.config.TenantID) {
		return identity.ConflictError{}
	}
	state, err := s.owner.workState(ctx, w)
	if err != nil {
		return err
	}
	if !s.matches(state) {
		return identity.ConflictError{}
	}
	return nil
}

func (a *RiskPolicyChangeAuthority) poolState(ctx context.Context, pool *database.Pool) (riskPolicyState, error) {
	var revision, generation, version string
	var digest []byte
	err := pool.Raw().QueryRow(ctx, a.currentSQL(false), a.profileArgs()...).Scan(&revision, &generation, &version, &digest)
	if err != nil {
		if cause := identity.CallerCause(ctx); cause != nil {
			return riskPolicyState{}, cause
		}
		return riskPolicyState{}, risk.ErrEvidenceUnavailable
	}
	return parseRiskPolicyState(revision, generation, version, digest)
}

func (r *Repository) requireManagedPolicyRead(ctx context.Context, pool *database.Pool, tenant string) error {
	if r.managedPolicy == nil {
		return nil
	}
	s := r.managedPolicy
	if tenant != string(s.owner.config.TenantID) {
		return identity.ConflictError{}
	}
	state, err := s.owner.poolState(ctx, pool)
	if err != nil {
		return err
	}
	if !s.matches(state) {
		return identity.ConflictError{}
	}
	return nil
}

// NewPolicyIssuer composes the existing core issuer with this exact managed
// native executor and actual immutable definition/key custody. Executor must be
// nil in c; the host retains the existing callback/clock/source lifetimes.
// Construction performs no IO or callbacks and starts no goroutines. This is
// the selected profile's issuance construction path, not another issuer engine.
func (e *Executor) NewPolicyIssuer(c risk.PhoneEvidenceIssuerConfig) (risk.PhoneEvidenceIssuer, error) {
	if e == nil || e.repository == nil || e.repository.managedPolicy == nil || c.Executor != nil {
		return risk.PhoneEvidenceIssuer{}, risk.ErrInvalidPolicy
	}
	c.Executor = e
	issuer, err := risk.NewPhoneEvidenceIssuer(c)
	if err != nil {
		return risk.PhoneEvidenceIssuer{}, err
	}
	s := e.repository.managedPolicy
	if issuer.PolicyBinding() != s.Binding() || issuer.EvidenceKeyVersion() != s.owner.config.DigestKeyGeneration || issuer.ValidateUseConfiguration(e.repository.policy, e.repository.keys) != nil {
		return risk.PhoneEvidenceIssuer{}, risk.ErrInvalidPolicy
	}
	return issuer, nil
}
