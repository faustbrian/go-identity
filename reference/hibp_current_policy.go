package reference

import (
	"context"
	"fmt"

	"github.com/faustbrian/go-identity/risk"
	"github.com/faustbrian/go-identity/risk/hibp"
	riskpg "github.com/faustbrian/go-identity/risk/postgres"
)

// HIBPCurrentPolicyScreening selects the published native current risk-policy
// providers through the original HIBP configuration switch/drain owner. It adds
// no cache, policy authority, generation, store or workers. Copies share existing
// bounded admission and Clients. All dependencies remain borrowed; stop and join
// callers before closing the original cache owners, then their dependencies.
type HIBPCurrentPolicyScreening struct {
	configuration *HIBPConfigurationScreening
	providers     [2]*riskpg.HIBPCurrentPolicyProvider
}

// NewHIBPCurrentPolicyScreening binds the exact actual cache pair, native
// configuration and native risk-policy owners without IO or mutating borrowed
// owners. Numeric audit risk versions and provider configuration versions remain
// distinct. The original observation delivery/telemetry and concrete Clients
// are reused; the actual native policy owner supplies pure normalization.
// Route this pair only through this selected owner, not the standalone clients.
func NewHIBPCurrentPolicyScreening(current, next *HIBPCacheScreening, configuration *riskpg.HIBPConfigurationChangeExecutor, policy *riskpg.RiskPolicyChangeExecutor) (*HIBPCurrentPolicyScreening, error) {
	selected, err := NewHIBPConfigurationScreening(current, next, configuration)
	if err != nil {
		return nil, err
	}
	p := &HIBPCurrentPolicyScreening{configuration: selected}
	for i, cache := range selected.providers {
		owner := cache.state.provider
		p.providers[i], err = riskpg.NewHIBPCurrentPolicyProvider(riskpg.HIBPCurrentPolicyProviderConfig{Client: owner.client, Observation: owner.observation, Configuration: configuration, Policy: policy})
		if err != nil {
			return nil, err
		}
	}
	return p, nil
}

// Assess uses the existing current configuration admission, bounded old-client
// drain and after-IO fence. The selected native provider additionally checks
// actual current policy/key metadata and both service epochs before/after IO.
// Original cached observation age and provider validity are never transferred
// between Clients or refreshed by a policy/configuration transition.
func (p *HIBPCurrentPolicyScreening) Assess(ctx context.Context, request hibp.CheckRequest) (risk.Signal, error) {
	if p == nil || p.configuration == nil || p.providers[0] == nil || p.providers[1] == nil {
		return risk.Signal{}, hibp.ErrInvalidConfiguration
	}
	return p.configuration.assess(ctx, request, [2]hibp.SignalProvider{p.providers[0], p.providers[1]})
}

// AssessCurrent passes original scope/signals through the actual selected
// native provider's current assessment. It invokes no checker or counter, renews
// no instant, and grants no password mutation or durable evidence authority.
// Selected protected effects must retain their original native Work guards.
func (p *HIBPCurrentPolicyScreening) AssessCurrent(ctx context.Context, scope risk.Context, signals []risk.Signal) (risk.Assessment, error) {
	if ctx == nil || p == nil || p.configuration == nil || p.providers[0] == nil || p.providers[1] == nil || scope.Tenant != string(p.configuration.tenant) {
		return risk.Assessment{}, hibp.ErrInvalidConfiguration
	}
	if err := ctx.Err(); err != nil {
		return risk.Assessment{}, err
	}
	select {
	case p.configuration.slots <- struct{}{}:
		defer func() { <-p.configuration.slots }()
	default:
		return risk.Assessment{}, hibp.ErrOverloaded
	}
	_, selected, err := p.configuration.current(ctx)
	if err != nil {
		return risk.Assessment{}, err
	}
	return p.providers[selected].AssessCurrent(ctx, scope, signals)
}

// Format hides borrowed native, provider and observation dependencies.
func (HIBPCurrentPolicyScreening) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("reference.HIBPCurrentPolicyScreening(redacted)"))
}

// MarshalJSON rejects automatic export of the selected runtime owner.
func (HIBPCurrentPolicyScreening) MarshalJSON() ([]byte, error) {
	return nil, risk.ErrSensitiveSerialization
}

// MarshalText rejects automatic textual runtime-owner export.
func (HIBPCurrentPolicyScreening) MarshalText() ([]byte, error) {
	return nil, risk.ErrSensitiveSerialization
}

var _ hibp.SignalProvider = (*HIBPCurrentPolicyScreening)(nil)
