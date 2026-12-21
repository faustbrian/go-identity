package postgres

import (
	"context"
	"fmt"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/risk"
	"github.com/faustbrian/go-identity/risk/hibp"
)

// HIBPCurrentPolicyProviderConfig borrows one actual immutable Client and the
// existing native configuration/policy owners. Observation selects the ordinary
// leaf audit delivery. The host retains all dependency lifetimes and must stop
// and join callers before closing the Client, pools, audit or telemetry owners.
// Construction performs no IO, provisioning, policy mutation or key rotation.
type HIBPCurrentPolicyProviderConfig struct {
	Client        *hibp.Client
	Observation   hibp.ObservationConfig
	Configuration *HIBPConfigurationChangeExecutor
	Policy        *RiskPolicyChangeExecutor
}

// HIBPCurrentPolicyProvider returns provider-neutral facts under actual current
// native configuration and risk-policy custody. It owns no cache, key, store,
// epoch or workers. Pure normalizers come only from the actual policy owner,
// never a caller's parallel startup policy. Copies share bounded admission and
// the borrowed concurrent-safe Client. Zero denies; no Close is needed here.
type HIBPCurrentPolicyProvider struct {
	configuration *HIBPConfigurationChangeExecutor
	policy        *RiskPolicyChangeExecutor
	binding       hibp.ConfigurationBinding
	generation    uint64
	tenant        identity.TenantID
	profile       identity.SubjectID
	providers     [2]hibp.SignalProvider
	slots         chan struct{}
}

// NewHIBPCurrentPolicyProvider binds one actual Client to its provisioned native
// profile and the existing concrete Current/Next policy definitions. It builds
// one ordinary ObservedChecker; both pure normalizers share that checker/cache.
// Configuration changes deny this immutable Client. The existing Reference
// configuration switch/drain owner, not this provider, owns Client handoff.
func NewHIBPCurrentPolicyProvider(c HIBPCurrentPolicyProviderConfig) (*HIBPCurrentPolicyProvider, error) {
	if c.Client == nil || c.Configuration == nil || c.Configuration.authority == nil || c.Configuration.coordinator == nil || c.Policy == nil || c.Policy.authority == nil || c.Policy.coordinator == nil {
		return nil, risk.ErrInvalidPolicy
	}
	binding := c.Client.ConfigurationBinding()
	tenant, profile, generation, err := c.Configuration.ClientGeneration(binding)
	configurationActor, policyActor := c.Configuration.caller.Request.Subject, c.Policy.caller.Request.Subject
	if err != nil || tenant != c.Policy.authority.config.TenantID || configurationActor.ID != policyActor.ID || configurationActor.Kind != policyActor.Kind {
		return nil, risk.ErrInvalidPolicy
	}
	observed, err := hibp.NewObservedChecker(c.Client, c.Observation)
	if err != nil {
		return nil, err
	}
	p := &HIBPCurrentPolicyProvider{configuration: c.Configuration, policy: c.Policy, binding: binding, generation: generation, tenant: tenant, profile: profile, slots: make(chan struct{}, binding.MaxWaiters())}
	for i, policy := range []risk.Policy{c.Policy.authority.config.Current, c.Policy.authority.config.Next} {
		p.providers[i], err = hibp.NewObservedSignalProvider(observed, policy)
		if err != nil {
			return nil, err
		}
	}
	return p, nil
}

type hibpPolicyCustody struct {
	configuration HIBPCurrentConfiguration
	policy        RiskCurrentPolicy
	selected      int
}

func (p *HIBPCurrentPolicyProvider) selectCurrent(configuration HIBPCurrentConfiguration, policy RiskCurrentPolicy) (int, error) {
	if !configuration.Valid() || configuration.owner != p.configuration || configuration.TenantID() != p.tenant || configuration.ProfileID() != p.profile || configuration.Binding() != p.binding || configuration.Generation() != p.generation {
		return 0, risk.ErrInvalidEvidenceExecution
	}
	cfg := p.policy.authority.config
	if !policy.Valid() || policy.TenantID() != p.tenant || policy.RiskPolicyID() != cfg.RiskPolicyID || policy.DigestKeyReference() != cfg.DigestKeyReference || policy.DigestKeyGeneration() != cfg.DigestKeyGeneration {
		return 0, risk.ErrInvalidEvidenceExecution
	}
	for i, actual := range []risk.Policy{cfg.Current, cfg.Next} {
		selection, err := p.policy.authority.SelectPolicy(actual)
		if err == nil && policy.Binding() == actual.Binding() && policy.Generation() == selection.generation {
			return i, nil
		}
	}
	return 0, risk.ErrInvalidEvidenceExecution
}

func (p *HIBPCurrentPolicyProvider) current(ctx context.Context) (hibpPolicyCustody, error) {
	configuration, err := p.configuration.CurrentConfiguration(ctx)
	if err != nil {
		return hibpPolicyCustody{}, err
	}
	policy, err := p.policy.CurrentPolicy(ctx)
	if err != nil {
		return hibpPolicyCustody{}, err
	}
	selected, err := p.selectCurrent(configuration, policy)
	return hibpPolicyCustody{configuration: configuration, policy: policy, selected: selected}, err
}

func (p *HIBPCurrentPolicyProvider) admit(ctx context.Context, tenant string) error {
	if ctx == nil || p == nil || p.configuration == nil || p.policy == nil || p.slots == nil || tenant != string(p.tenant) {
		return risk.ErrInvalidEvidenceExecution
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	select {
	case p.slots <- struct{}{}:
		return nil
	default:
		return hibp.ErrOverloaded
	}
}

func (p *HIBPCurrentPolicyProvider) confirm(ctx context.Context, before hibpPolicyCustody) error {
	after, err := p.current(ctx)
	if err != nil {
		return err
	}
	if before != after {
		return risk.ErrInvalidEvidenceExecution
	}
	return nil
}

// Assess fences actual current configuration, policy generation, existing key
// reference/generation and both service epochs before/after ordinary observed
// provider IO. Audit attribution must name the selected numeric risk version;
// request.PolicyVersion remains the distinct immutable provider configuration.
// Transitions during IO return no usable signal. Original leaf observation,
// provider validity and audit failure/reconciliation identity remain unchanged.
func (p *HIBPCurrentPolicyProvider) Assess(ctx context.Context, request hibp.CheckRequest) (risk.Signal, error) {
	if err := p.admit(ctx, string(request.TenantID)); err != nil {
		return risk.Signal{}, err
	}
	defer func() { <-p.slots }()
	before, err := p.current(ctx)
	if err != nil {
		return risk.Signal{}, err
	}
	if request.PolicyVersion != p.binding.Version() || request.Attribution == nil || request.Attribution.PolicyVersion != before.policy.Binding().Version() {
		return risk.Signal{}, risk.ErrInvalidEvidenceExecution
	}
	signal, err := p.providers[before.selected].Assess(ctx, request)
	if err != nil {
		return signal, err
	}
	if err := p.confirm(ctx, before); err != nil {
		return risk.Signal{}, err
	}
	return signal, nil
}

// AssessCurrent passes the original scope and supplied facts to the actual
// native policy owner's pure assessment, fenced by the same current custody.
// It invokes no checker, renews no instant, and grants no protected-effect or
// durable RiskEvidence authority. Such effects must retain their existing
// selected original-Work participants and primary selection checks.
func (p *HIBPCurrentPolicyProvider) AssessCurrent(ctx context.Context, scope risk.Context, signals []risk.Signal) (risk.Assessment, error) {
	if err := p.admit(ctx, scope.Tenant); err != nil {
		return risk.Assessment{}, err
	}
	defer func() { <-p.slots }()
	before, err := p.current(ctx)
	if err != nil {
		return risk.Assessment{}, err
	}
	assessment, err := p.policy.AssessCurrent(ctx, scope, signals)
	if err != nil {
		return risk.Assessment{}, err
	}
	if err := p.confirm(ctx, before); err != nil {
		return risk.Assessment{}, err
	}
	return assessment, nil
}

// Format hides borrowed owners, provider configuration and observation sinks.
func (HIBPCurrentPolicyProviderConfig) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("HIBPCurrentPolicyProviderConfig(redacted)"))
}
func (HIBPCurrentPolicyProviderConfig) MarshalJSON() ([]byte, error) {
	return nil, risk.ErrSensitiveSerialization
}
func (HIBPCurrentPolicyProviderConfig) MarshalText() ([]byte, error) {
	return nil, risk.ErrSensitiveSerialization
}
func (HIBPCurrentPolicyProvider) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("HIBPCurrentPolicyProvider(redacted)"))
}
func (HIBPCurrentPolicyProvider) MarshalJSON() ([]byte, error) {
	return nil, risk.ErrSensitiveSerialization
}
func (HIBPCurrentPolicyProvider) MarshalText() ([]byte, error) {
	return nil, risk.ErrSensitiveSerialization
}

var _ hibp.SignalProvider = (*HIBPCurrentPolicyProvider)(nil)
