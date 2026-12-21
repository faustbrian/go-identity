package reference

import (
	"context"
	"fmt"
	"io"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
)

func validateCanonicalSessionCacheSelection(c StoreConfiguration) error {
	if c.Session == nil {
		return nil
	}
	invalid := identity.InvalidInputError{Field: "reference_session_canonical_cache"}
	if c.Session.CanonicalCacheHistory && !c.Session.CanonicalLifecycleHistory {
		return invalid
	}
	if c.Session.Cache == nil || !c.Session.Cache.CanonicalLifecycle {
		return nil
	}
	if !c.Session.CanonicalCacheHistory || !c.Session.CanonicalLifecycleHistory || c.HTTPSession == nil || !c.HTTPSession.SelfRevoke || !c.HTTPSession.CanonicalSelfRevokeLifecycle {
		return invalid
	}
	return validateCanonicalSessionSelfRevokeSelection(c)
}

// CanonicalSessionCacheService is a selected trusted-worker port, not session
// authority or an event dispatcher. Apply authenticates exact original event
// bytes against the native revocation row, invalidates the existing graph-owned
// cache outside SQL, and confirms only known success on that same row. Status
// reads historical confirmation without invalidating. Neither grants a session,
// changes validity, extends freshness nor acknowledges any other consumer.
// Calls require initialized graph custody and an allowed tenant. Retained
// handles fail after Close; the graph borrows and drains both native owners.
type CanonicalSessionCacheService struct{ state *storeState }

// CanonicalSessionCache obtains a lazy selected handle without connecting to
// PostgreSQL or Valkey. Canonical publication alone does not select a consumer.
func (f FeatureSet) CanonicalSessionCache() (*CanonicalSessionCacheService, error) {
	s := f.state
	if s == nil {
		return nil, identity.InvalidInputError{Field: "reference_session_canonical_cache"}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.features == nil || !s.features.composed || !canonicalSessionCacheSelected(s.features.session) {
		return nil, identity.UnavailableError{}
	}
	return &CanonicalSessionCacheService{state: s}, nil
}

func canonicalSessionCacheSelected(owner *sessionState) bool {
	return owner != nil && owner.canonicalLifecycleHistory && owner.canonicalCacheHistory && owner.cache != nil && owner.cache.canonicalLifecycle
}

// Apply consumes only the exact published session.revoked.v1 event. Confirmed
// duplicates return durable progress without advancing the cache fill barrier.
func (s *CanonicalSessionCacheService) Apply(ctx context.Context, event identity.LifecycleEnvelopeV1) (sessionpg.CanonicalSessionCacheProgress, error) {
	native, bounded, done, err := s.enter(ctx, event)
	if err != nil {
		return sessionpg.CanonicalSessionCacheProgress{}, err
	}
	defer done()
	return native.Invalidate(bounded, event)
}

// Status returns only native historical progress for the exact event and
// immutable cache projection. It performs no cache invalidation or new binding.
func (s *CanonicalSessionCacheService) Status(ctx context.Context, event identity.LifecycleEnvelopeV1) (sessionpg.CanonicalSessionCacheProgress, error) {
	native, bounded, done, err := s.enter(ctx, event)
	if err != nil {
		return sessionpg.CanonicalSessionCacheProgress{}, err
	}
	defer done()
	return native.Status(bounded, event)
}

func (s *CanonicalSessionCacheService) enter(ctx context.Context, event identity.LifecycleEnvelopeV1) (*sessionpg.CanonicalSessionCacheInvalidator, context.Context, func(), error) {
	if s == nil || !event.Valid() || event.Record().Schema != identity.LifecycleSessionRevokedV1 {
		return nil, nil, nil, identity.InvalidInputError{Field: "reference_session_canonical_cache"}
	}
	bounded, done, err := (composedPasswordReset{state: s.state}).enter(ctx, event.Record().TenantID)
	if err != nil {
		return nil, nil, nil, err
	}
	s.state.mu.Lock()
	owner := s.state.features.session
	if !canonicalSessionCacheSelected(owner) || owner.cache.native == nil {
		s.state.mu.Unlock()
		done()
		return nil, nil, nil, identity.UnavailableError{}
	}
	cache := owner.cache.native
	config := owner.canonicalCacheRepository
	// Native confirmation caps SQL/cache work at five seconds. The selected
	// cache's validated (at most five-second) budget can only shorten it.
	if config.MaximumDuration > owner.cache.config.MaximumDuration {
		config.MaximumDuration = owner.cache.config.MaximumDuration
	}
	s.state.mu.Unlock()
	native, err := sessionpg.NewCanonicalSessionCacheInvalidator(s.state.pool, config, cache)
	if err != nil {
		done()
		return nil, nil, nil, err
	}
	return native, bounded, done, nil
}

func (*CanonicalSessionCacheService) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "reference.CanonicalSessionCacheService(redacted)")
}

func (*CanonicalSessionCacheService) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

func (*CanonicalSessionCacheService) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
