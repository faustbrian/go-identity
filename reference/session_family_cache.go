package reference

import (
	"context"
	"fmt"
	"io"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	sessionvalkey "github.com/faustbrian/go-identity/session/valkey"
)

// SessionFamilyCacheConfiguration selects the original native retired-token
// replay guard and canonical family cache confirmation. ActorID is a trusted
// configured opaque service-account identity, never taken from an event, token
// owner or request. The graph supplies its existing execution, keys and cache.
// This selects no HTTP route, raw-family mutation or background worker.
type SessionFamilyCacheConfiguration struct{ ActorID identity.ActorID }

type sessionFamilyCacheState struct {
	history    bool
	repository sessionpg.Config
	guard      *sessionpg.FamilyReplayGuard
}

func validateSessionFamilyCacheSelection(c StoreConfiguration) error {
	if c.Session == nil {
		return nil
	}
	s := c.Session
	invalid := identity.InvalidInputError{Field: "reference_session_family_cache"}
	if s.CanonicalFamilyCacheHistory && (!s.CanonicalLifecycleHistory || !s.RotationHistory) {
		return invalid
	}
	if s.CanonicalFamilyCache == nil {
		return nil
	}
	if !s.CanonicalFamilyCacheHistory || s.Cache == nil {
		return invalid
	}
	if _, err := identity.ParseSubjectID(string(s.CanonicalFamilyCache.ActorID)); err != nil {
		return invalid
	}
	return nil
}

func composeSessionFamilyCache(c StoreConfiguration, d ReferenceDependencies) (*sessionFamilyCacheState, error) {
	if c.Session == nil || !c.Session.CanonicalFamilyCacheHistory {
		return nil, nil
	}
	e := c.Session.Native.Execution
	owner := &sessionFamilyCacheState{history: true, repository: e.Repository}
	if c.Session.CanonicalFamilyCache == nil {
		return owner, nil
	}
	owner.repository.MaximumDuration = min(owner.repository.MaximumDuration, c.Session.Cache.Valkey.MaximumDuration)
	guard, err := sessionpg.NewFamilyReplayGuard(d.PostgreSQL, sessionpg.FamilyReplayGuardConfig{
		Execution: e, LookupKeys: c.Session.Native.Validation.LookupKeys,
		ActorID: c.Session.CanonicalFamilyCache.ActorID, CanonicalLifecycle: true, CanonicalCacheCheckpoint: true,
	})
	if err != nil {
		return nil, err
	}
	owner.guard = guard
	return owner, nil
}

func sessionFamilyCacheSelected(s *sessionState) bool {
	return s != nil && s.canonicalLifecycleHistory && s.familyCache != nil && s.familyCache.history && s.familyCache.guard != nil && s.cache != nil
}

// CanonicalSessionFamilyCacheService is a selected trusted-worker port to the
// original native guard and durable confirmation. CheckReplay derives family
// authority only from original retired-token lineage under current configured
// service-actor policy and expiry. Apply/Status accept only the exact captured
// family event and immutable graph-owned cache projection. They never issue a
// credential, extend validity or acknowledge another lifecycle consumer.
// Calls require initialized graph/tenant custody, honor earlier cancellation
// and deadlines, and drain before Close. No goroutine or dependency is owned.
type CanonicalSessionFamilyCacheService struct{ state *storeState }

// CanonicalSessionFamilyCache obtains a lazy explicitly selected handle without
// I/O. Retained-only history and ordinary/single-session caches do not select it.
func (f FeatureSet) CanonicalSessionFamilyCache() (*CanonicalSessionFamilyCacheService, error) {
	s := f.state
	if s == nil {
		return nil, identity.InvalidInputError{Field: "reference_session_family_cache"}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.features == nil || !s.features.composed || !sessionFamilyCacheSelected(s.features.session) {
		return nil, identity.UnavailableError{}
	}
	return &CanonicalSessionFamilyCacheService{state: s}, nil
}

// CheckReplay delegates only to the original native replay guard. Input selects
// no actor or family. A zero result is neutral, not authentication or proof that
// an earlier command did not commit. Preserve original command/event identities.
func (s *CanonicalSessionFamilyCacheService) CheckReplay(ctx context.Context, input sessionpg.FamilyReplayInput) (identity.CommandResult, error) {
	owner, _, bounded, done, err := s.enterTenant(ctx, input.TenantID)
	if err != nil {
		return identity.CommandResult{}, err
	}
	defer done()
	return owner.guard.CheckReplay(bounded, input)
}

// Apply invalidates the existing cache family outside SQL and confirms only
// known success on the original native family row. Exact confirmed duplicates
// remain historical and do not advance the cache's in-flight fill barrier.
func (s *CanonicalSessionFamilyCacheService) Apply(ctx context.Context, event identity.LifecycleEnvelopeV1) (sessionpg.CanonicalSessionCacheProgress, error) {
	native, bounded, done, err := s.enter(ctx, event)
	if err != nil {
		return sessionpg.CanonicalSessionCacheProgress{}, err
	}
	defer done()
	return native.Invalidate(bounded, event)
}

// Status returns retained exact-event progress without invalidation or a new
// projection binding. It is not current session eligibility or renewed expiry.
func (s *CanonicalSessionFamilyCacheService) Status(ctx context.Context, event identity.LifecycleEnvelopeV1) (sessionpg.CanonicalSessionCacheProgress, error) {
	native, bounded, done, err := s.enter(ctx, event)
	if err != nil {
		return sessionpg.CanonicalSessionCacheProgress{}, err
	}
	defer done()
	return native.Status(bounded, event)
}

func (s *CanonicalSessionFamilyCacheService) enter(ctx context.Context, event identity.LifecycleEnvelopeV1) (*sessionpg.CanonicalFamilyCacheInvalidator, context.Context, func(), error) {
	if !event.Valid() || event.Record().Schema != identity.LifecycleSessionFamilyRevokedV1 {
		return nil, nil, nil, identity.InvalidInputError{Field: "reference_session_family_cache"}
	}
	owner, cache, bounded, done, err := s.enterTenant(ctx, event.Record().TenantID)
	if err != nil {
		return nil, nil, nil, err
	}
	config := owner.repository
	native, err := sessionpg.NewCanonicalFamilyCacheInvalidator(s.state.pool, config, cache)
	if err != nil {
		done()
		return nil, nil, nil, err
	}
	return native, bounded, done, nil
}

func (s *CanonicalSessionFamilyCacheService) enterTenant(ctx context.Context, tenant identity.TenantID) (*sessionFamilyCacheState, *sessionvalkey.Cache, context.Context, func(), error) {
	if s == nil {
		return nil, nil, nil, nil, identity.InvalidInputError{Field: "reference_session_family_cache"}
	}
	bounded, done, err := (composedPasswordReset{state: s.state}).enter(ctx, tenant)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	s.state.mu.Lock()
	owner := s.state.features.session
	if !sessionFamilyCacheSelected(owner) || owner.cache.native == nil {
		s.state.mu.Unlock()
		done()
		return nil, nil, nil, nil, identity.UnavailableError{}
	}
	family, cache := owner.familyCache, owner.cache.native
	s.state.mu.Unlock()
	return family, cache, bounded, done, nil
}

func (*CanonicalSessionFamilyCacheService) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "reference.CanonicalSessionFamilyCacheService(redacted)")
}
func (*CanonicalSessionFamilyCacheService) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (*CanonicalSessionFamilyCacheService) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
