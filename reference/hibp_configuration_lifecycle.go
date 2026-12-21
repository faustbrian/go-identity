package reference

import (
	"context"
	"fmt"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/risk"
	"github.com/faustbrian/go-identity/risk/hibp"
	riskpg "github.com/faustbrian/go-identity/risk/postgres"
)

// ConfigurationBinding reports the actual concrete Client's immutable settings,
// not the caller's version label or current native permission. It performs no IO
// or cache access and returns invalid metadata for a zero Reference owner.
func (s *HIBPCacheScreening) ConfigurationBinding() hibp.ConfigurationBinding {
	if s == nil || s.state == nil || s.state.provider == nil || s.state.provider.client == nil {
		return hibp.ConfigurationBinding{}
	}
	return s.state.provider.client.ConfigurationBinding()
}

// HIBPConfigurationScreening gates the actual existing cache/screening owner by
// native current configuration before cache/provider access and after IO. It
// adds no local authorization epoch, configuration registry or worker. Copies
// share the concrete Clients and bounded admission channel. The selected next
// Client cannot access its provider until the original Client has drained.
// Dependencies remain borrowed; stop/join callers before closing either owner.
type HIBPConfigurationScreening struct {
	providers [2]*HIBPCacheScreening
	native    *riskpg.HIBPConfigurationChangeExecutor
	bindings  [2]hibp.ConfigurationBinding
	tenant    identity.TenantID
	profile   identity.SubjectID
	initial   uint64        // immutable native expectation, never advanced locally
	slots     chan struct{} // bounded caller admission; no goroutines; never closed
}

// NewHIBPConfigurationScreening selects the exact existing current/next cache
// owners and trusted native composition. Construction performs no IO or state
// mutation. Swapped Clients, relabeled settings, foreign scope and zero owners
// reject. The minimum concrete MaxWaiters bounds native admission; saturation
// rejects immediately. The host must route this pair through one managed owner,
// not bypass it by screening directly with either borrowed cache owner.
func NewHIBPConfigurationScreening(current, next *HIBPCacheScreening, native *riskpg.HIBPConfigurationChangeExecutor) (*HIBPConfigurationScreening, error) {
	if current == nil || next == nil || current.state == nil || next.state == nil || native == nil {
		return nil, hibp.ErrInvalidConfiguration
	}
	bindings := [2]hibp.ConfigurationBinding{current.ConfigurationBinding(), next.ConfigurationBinding()}
	if !bindings[0].Valid() || !bindings[1].Valid() {
		return nil, hibp.ErrInvalidConfiguration
	}
	tenant, profile, generation, err := native.ClientGeneration(bindings[0])
	if err != nil {
		return nil, err
	}
	nextTenant, nextProfile, nextGeneration, err := native.ClientGeneration(bindings[1])
	if err != nil {
		return nil, err
	}
	if nextTenant != tenant || nextProfile != profile || generation == ^uint64(0) || nextGeneration != generation+1 ||
		tenant != current.state.tenant || profile != current.state.profile || tenant != next.state.tenant || profile != next.state.profile {
		return nil, risk.ErrInvalidPolicy
	}
	limit := min(bindings[0].MaxWaiters(), bindings[1].MaxWaiters())
	return &HIBPConfigurationScreening{providers: [2]*HIBPCacheScreening{current, next}, native: native, bindings: bindings, tenant: tenant, profile: profile, initial: generation, slots: make(chan struct{}, limit)}, nil
}

func (s *HIBPConfigurationScreening) current(ctx context.Context) (riskpg.HIBPCurrentConfiguration, int, error) {
	current, err := s.native.CurrentConfiguration(ctx)
	if err != nil {
		return riskpg.HIBPCurrentConfiguration{}, 0, err
	}
	if current.Valid() && current.TenantID() == s.tenant && current.ProfileID() == s.profile {
		for i, binding := range s.bindings {
			if current.Generation() == s.initial+uint64(i) && current.Binding() == binding {
				return current, i, nil
			}
		}
	}
	return riskpg.HIBPCurrentConfiguration{}, 0, risk.ErrInvalidEvidenceExecution
}

// Assess preserves original neutral provider/audit behavior and timestamps only
// while the exact concrete configuration, native aggregate and current service
// epoch remain unchanged across IO. Old/foreign/unavailable custody fails before
// cache/provider access; crossing a transition cannot return usable evidence.
// Separate immutable current/next Clients retain separate private caches. No
// observation, expiry or cached provider data is transferred or renewed here.
func (s *HIBPConfigurationScreening) Assess(ctx context.Context, request hibp.CheckRequest) (risk.Signal, error) {
	if s == nil {
		return risk.Signal{}, hibp.ErrInvalidConfiguration
	}
	return s.assess(ctx, request, [2]hibp.SignalProvider{s.providers[0], s.providers[1]})
}

// Both ordinary and current-policy composition retain this sole configuration
// selection/drain engine. Only the exact constructed provider pair differs.
func (s *HIBPConfigurationScreening) assess(ctx context.Context, request hibp.CheckRequest, providers [2]hibp.SignalProvider) (risk.Signal, error) {
	if ctx == nil || s == nil || s.providers[0] == nil || s.providers[1] == nil || s.native == nil || request.TenantID != s.tenant {
		return risk.Signal{}, hibp.ErrInvalidConfiguration
	}
	if err := ctx.Err(); err != nil {
		return risk.Signal{}, err
	}
	select {
	case s.slots <- struct{}{}:
		defer func() { <-s.slots }()
	default:
		return risk.Signal{}, hibp.ErrOverloaded
	}
	before, selected, err := s.current(ctx)
	if err != nil {
		return risk.Signal{}, err
	}
	if request.PolicyVersion != s.bindings[selected].Version() {
		return risk.Signal{}, risk.ErrInvalidEvidenceExecution
	}
	if selected == 1 {
		// Reuse the original Client's idempotent cancel/drain contract. No lock,
		// detached context, worker, local authorization state or second shutdown
		// authority is added. Every next-provider access waits for actual old work
		// to finish, retaining the selected per-process outbound bound of eight.
		drain, cancel := context.WithTimeout(ctx, 10*time.Second)
		err := s.providers[0].Close(drain)
		cancel()
		if err != nil {
			return risk.Signal{}, err
		}
		confirmed, index, err := s.current(ctx)
		if err != nil {
			return risk.Signal{}, err
		}
		if index != selected || confirmed.Version() != before.Version() || confirmed.AuthorityVersion() != before.AuthorityVersion() {
			return risk.Signal{}, risk.ErrInvalidEvidenceExecution
		}
	}
	signal, err := providers[selected].Assess(ctx, request)
	if err != nil {
		return signal, err
	}
	after, index, err := s.current(ctx)
	if err != nil {
		return risk.Signal{}, err
	}
	if index != selected || before.Version() != after.Version() || before.AuthorityVersion() != after.AuthorityVersion() {
		return risk.Signal{}, risk.ErrInvalidEvidenceExecution
	}
	return signal, nil
}

// Format hides trusted native/provider dependencies and deployment metadata.
func (HIBPConfigurationScreening) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("reference.HIBPConfigurationScreening(redacted)"))
}

// MarshalJSON rejects implicit trusted-owner export.
func (HIBPConfigurationScreening) MarshalJSON() ([]byte, error) {
	return nil, risk.ErrSensitiveSerialization
}

// MarshalText rejects implicit trusted-owner export.
func (HIBPConfigurationScreening) MarshalText() ([]byte, error) {
	return nil, risk.ErrSensitiveSerialization
}
