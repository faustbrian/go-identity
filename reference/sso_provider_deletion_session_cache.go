package reference

import (
	"context"
	"fmt"

	identity "github.com/faustbrian/go-identity"
	sessionvalkey "github.com/faustbrian/go-identity/session/valkey"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

// SSOProviderDeletionSessionCacheConfiguration selects invalidation of the
// graph's ordinary session cache for an original provider deletion. It requires
// the retained cache progress history, selected native session continuation and
// Session.Cache. Construction starts no worker and opens no transport.
type SSOProviderDeletionSessionCacheConfiguration struct {
	// Apply additionally selects native signed cache consumer application.
	// False permits settlement only; neither value finalizes the provider.
	Apply bool
}

type ssoProviderDeletionSessionCacheState struct {
	sessions *ssoProviderDeletionSessionState
	cache    *sessionCacheState
	apply    bool
}

// The concrete graph-owned cache implements the upstream consumer contract;
// an operator cannot supply an invalidator or a projection digest.
var _ ssopg.ProviderDeletionSessionCacheInvalidator = (*sessionvalkey.Cache)(nil)

func composeSSOProviderDeletionSessionCache(c StoreConfiguration, sessions *ssoProviderDeletionSessionState, owner *sessionState) (*ssoProviderDeletionSessionCacheState, error) {
	invalid := identity.InvalidInputError{Field: "reference_sso_provider_deletion_session_cache"}
	if c.SSOProviderDeletionSessionCacheHistory && sessions == nil {
		return nil, invalid
	}
	selected := c.SSOProviderDeletionSessionCache
	if selected == nil {
		return nil, nil
	}
	if !c.SSOProviderDeletionSessionCacheHistory || sessions == nil || owner == nil || owner.cache == nil {
		return nil, invalid
	}
	return &ssoProviderDeletionSessionCacheState{sessions: sessions, cache: owner.cache, apply: selected.Apply}, nil
}

// SSOProviderDeletionSessionCacheService exposes bounded native settlement and
// separately selected cache application. It shares the initialized graph's
// cache and lifetime; it cannot retire sessions, supply receipts or close another
// consumer. Finish native session retirement and application first.
type SSOProviderDeletionSessionCacheService struct {
	state    *storeState
	selected *ssoProviderDeletionSessionCacheState
}

func (*SSOProviderDeletionSessionCacheService) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("reference.SSOProviderDeletionSessionCacheService(redacted)"))
}

func (*SSOProviderDeletionSessionCacheService) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}

func (*SSOProviderDeletionSessionCacheService) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}

// SSOProviderDeletionSessionCache returns only the explicitly selected Go port.
// Every operation requires successful initialization and current native policy.
// Selection exposes no HTTP route, background worker or provider finalizer.
func (f FeatureSet) SSOProviderDeletionSessionCache() (*SSOProviderDeletionSessionCacheService, error) {
	if f.state == nil {
		return nil, identity.UnavailableError{}
	}
	f.state.mu.Lock()
	defer f.state.mu.Unlock()
	features := f.state.features
	if f.state.closed || features == nil || !features.composed || features.ssoProviderDeletionSessionCache == nil {
		return nil, identity.UnavailableError{}
	}
	return &SSOProviderDeletionSessionCacheService{state: f.state, selected: features.ssoProviderDeletionSessionCache}, nil
}

// Settle invalidates at most 64 original session IDs using the retained native
// cursor. ExpectedRevision and failed/recover checkpoint selectors pass through
// unchanged. An unavailable cache reply retains the unresolved original target;
// navigation exhaustion alone is neither a checkpoint nor acknowledgement.
func (s *SSOProviderDeletionSessionCacheService) Settle(ctx context.Context, scope SSOProviderDeletionSessionScope, query ssopg.ProviderDeletionSessionCacheInvalidationQuery) (ssopg.ProviderDeletionSessionCacheInvalidationResult, error) {
	bounded, owner, done, err := s.enter(ctx, scope)
	if err != nil {
		return ssopg.ProviderDeletionSessionCacheInvalidationResult{}, err
	}
	defer done()
	return owner.SettleProviderDeletionSessionCacheBatch(bounded, scope.ProviderID, scope.CascadeID, scope.Generation, query)
}

// Apply asks the native owner to sign and apply only its retained exhausted
// cache checkpoint. Failed is an exact proved noncommit, not an unknown cache
// reply. No caller-supplied receipt, cursor, projection or session ID is accepted.
func (s *SSOProviderDeletionSessionCacheService) Apply(ctx context.Context, scope SSOProviderDeletionSessionScope, failed identity.CommandID) (ssopg.ProviderDeletionSessionCacheConsumerApplicationResult, error) {
	bounded, owner, done, err := s.enter(ctx, scope)
	if err != nil {
		return ssopg.ProviderDeletionSessionCacheConsumerApplicationResult{}, err
	}
	defer done()
	if !s.selected.apply {
		return ssopg.ProviderDeletionSessionCacheConsumerApplicationResult{}, identity.UnavailableError{}
	}
	owner, err = owner.WithProviderDeletionSessionCacheConsumerApplication()
	if err != nil {
		return ssopg.ProviderDeletionSessionCacheConsumerApplicationResult{}, err
	}
	return owner.ApplyProviderDeletionSessionCacheAcknowledgement(bounded, scope.ProviderID, scope.CascadeID, scope.Generation, failed)
}

func (s *SSOProviderDeletionSessionCacheService) enter(ctx context.Context, scope SSOProviderDeletionSessionScope) (context.Context, *ssopg.ProviderService, func(), error) {
	if s == nil || s.state == nil || s.selected == nil || s.selected.sessions == nil || s.selected.cache == nil {
		return nil, nil, nil, identity.UnavailableError{}
	}
	// The native session port already owns tenant/provider scope validation,
	// current operator admission and the graph's initialization/lifetime lease.
	sessions := &SSOProviderDeletionSessionService{state: s.state, selected: s.selected.sessions}
	bounded, owner, done, err := sessions.enter(ctx, scope)
	if err != nil {
		return nil, nil, nil, err
	}
	features := s.state.features
	if features.ssoProviderDeletionSessionCache != s.selected || features.ssoProviderDeletionSession != s.selected.sessions ||
		features.session == nil || features.session.cache != s.selected.cache || s.selected.cache.native == nil {
		done()
		return nil, nil, nil, identity.UnavailableError{}
	}
	owner, err = owner.WithProviderDeletionSessionCacheInvalidation(s.selected.cache.native)
	if err != nil {
		done()
		return nil, nil, nil, err
	}
	return bounded, owner, done, nil
}
