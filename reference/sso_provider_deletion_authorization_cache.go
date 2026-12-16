package reference

import (
	"context"
	"fmt"
	"maps"

	identity "github.com/faustbrian/go-identity"
	organization "github.com/faustbrian/go-organization"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

// SSOProviderDeletionAuthorizationCacheConfiguration selects only the native
// authorization/valkey acknowledgement. It requires the retained cache history,
// the authorization consumer verifier and the exact graph-owned organization
// role projection. Signing retains its own keys; no caller supplies a receipt,
// epoch or projection identity. It selects no route, worker or finalizer.
type SSOProviderDeletionAuthorizationCacheConfiguration struct {
	Signing ssopg.ProviderDeletionAuthorizationCacheAcknowledgementConfig
}

func (SSOProviderDeletionAuthorizationCacheConfiguration) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("reference.SSOProviderDeletionAuthorizationCacheConfiguration(redacted)"))
}
func (SSOProviderDeletionAuthorizationCacheConfiguration) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (SSOProviderDeletionAuthorizationCacheConfiguration) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}

type ssoProviderDeletionAuthorizationCacheState struct {
	owner  *ssoProviderDeletionAuthorizationState
	config SSOProviderDeletionAuthorizationCacheConfiguration
}

func composeSSOProviderDeletionAuthorizationCache(c StoreConfiguration, owner *ssoProviderDeletionAuthorizationState) (*ssoProviderDeletionAuthorizationCacheState, error) {
	n := c.SSOProviderDeletionAuthorizationCache
	if n == nil {
		return nil, nil
	}
	invalid := identity.InvalidInputError{Field: "reference_sso_provider_deletion_authorization_cache"}
	if !c.SSOProviderDeletionAuthorizationCacheHistory || owner == nil || owner.owner == nil || owner.owner.owner == nil {
		return nil, invalid
	}
	deletion := owner.owner.owner
	if deletion.provider.Organizations == nil {
		return nil, invalid
	}
	if _, err := deletion.provider.Organizations.ProviderRoleProjectionDigest(deletion.scope.TenantID, organization.ID(deletion.scope.OrganizationID)); err != nil {
		return nil, invalid
	}
	var zero identity.LifecycleAcknowledgementEvidenceKey
	if n.Signing.CurrentKeyVersion == 0 || len(n.Signing.Keys) > 64 || n.Signing.Keys[n.Signing.CurrentKeyVersion] == zero {
		return nil, invalid
	}
	for version, key := range n.Signing.Keys {
		if version == 0 || key == zero {
			return nil, invalid
		}
	}
	config := *n
	config.Signing.Keys = maps.Clone(n.Signing.Keys)
	return &ssoProviderDeletionAuthorizationCacheState{owner: owner, config: config}, nil
}

// SSOProviderDeletionAuthorizationCacheService joins the initialized graph's
// lifetime and delegates the distinct cache acknowledgement to native SSO.
// Copies share immutable configuration and are safe for concurrent calls.
type SSOProviderDeletionAuthorizationCacheService struct{ state *storeState }

func (*SSOProviderDeletionAuthorizationCacheService) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("reference.SSOProviderDeletionAuthorizationCacheService(redacted)"))
}
func (*SSOProviderDeletionAuthorizationCacheService) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (*SSOProviderDeletionAuthorizationCacheService) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}

// SSOProviderDeletionAuthorizationCache returns the explicitly selected Go
// port without I/O. Retaining installed history alone exposes no operation.
func (f FeatureSet) SSOProviderDeletionAuthorizationCache() (*SSOProviderDeletionAuthorizationCacheService, error) {
	if f.state == nil {
		return nil, identity.UnavailableError{}
	}
	f.state.mu.Lock()
	defer f.state.mu.Unlock()
	if f.state.closed || f.state.features == nil || !f.state.features.composed || f.state.features.ssoProviderDeletionAuthorizationCache == nil {
		return nil, identity.UnavailableError{}
	}
	return &SSOProviderDeletionAuthorizationCacheService{state: f.state}, nil
}

// Apply verifies the original authorization acknowledgement and advances only
// the configured role projection under current durable authority. An unknown
// transport outcome yields no acknowledgement; repeat the exact original scope.
// Failed selects only a native proved noncommit, not an external cache error.
func (s *SSOProviderDeletionAuthorizationCacheService) Apply(ctx context.Context, r SSOProviderDeletionAuthorizationScope, failed identity.CommandID) (ssopg.ProviderDeletionAuthorizationCacheApplicationResult, error) {
	var out ssopg.ProviderDeletionAuthorizationCacheApplicationResult
	if s == nil || s.state == nil {
		return out, identity.UnavailableError{}
	}
	bounded, done, err := s.state.enterFeature(ctx, true)
	if err != nil {
		return out, err
	}
	defer done()
	selected := s.state.features.ssoProviderDeletionAuthorizationCache
	if selected == nil || s.state.tenants[string(r.Authentication.TenantID)] == nil {
		return out, identity.UnavailableError{}
	}
	authorization := selected.owner
	owner, err := authorization.owner.owner.nativeDeletionOperator(r.Authentication, r.Network, authorization.config.Authorization)
	if err != nil {
		return out, err
	}
	owner, err = owner.WithProviderDeletionOrganizationConsumerApplication(authorization.owner.config.Signing)
	if err != nil {
		return out, err
	}
	owner, err = owner.WithProviderDeletionAuthorizationConsumerApplication(authorization.config.Signing)
	if err != nil {
		return out, err
	}
	owner, err = owner.WithProviderDeletionAuthorizationCacheApplication(selected.config.Signing)
	if err != nil {
		return out, err
	}
	return owner.ApplyProviderDeletionAuthorizationCacheAcknowledgement(bounded, r.ProviderID, r.CascadeID, r.Generation, failed)
}
