package reference

import (
	"context"
	"fmt"
	"maps"
	"net/netip"

	identity "github.com/faustbrian/go-identity"
	organization "github.com/faustbrian/go-organization"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

// SSOProviderDeletionOrganizationConfiguration selects bounded retirement and
// application of the organization receipt on the original pending deletion.
// The deployment owns the current operator policy and retained signing keys.
// No worker, HTTP route, audit operator or terminal cascade is selected.
type SSOProviderDeletionOrganizationConfiguration struct {
	Authorization ssopg.ProviderDeleteAuthorization
	Signing       ssopg.ProviderDeletionOrganizationAcknowledgementConfig
}

func (SSOProviderDeletionOrganizationConfiguration) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("reference.SSOProviderDeletionOrganizationConfiguration(redacted)"))
}

func (SSOProviderDeletionOrganizationConfiguration) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}

func (SSOProviderDeletionOrganizationConfiguration) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}

type ssoProviderDeletionOrganizationState struct {
	owner  *ssoProviderDeletionState
	config SSOProviderDeletionOrganizationConfiguration
}

func composeSSOProviderDeletionOrganization(c *SSOProviderDeletionOrganizationConfiguration, owner *ssoProviderDeletionState) (*ssoProviderDeletionOrganizationState, error) {
	if c == nil {
		return nil, nil
	}
	invalid := identity.InvalidInputError{Field: "reference_sso_provider_deletion_organization"}
	var missing identity.LifecycleAcknowledgementEvidenceKey
	if owner == nil || nilServerDependency(c.Authorization) || c.Signing.CurrentKeyVersion == 0 ||
		len(c.Signing.Keys) > 64 || c.Signing.Keys[c.Signing.CurrentKeyVersion] == missing {
		return nil, invalid
	}
	for version, key := range c.Signing.Keys {
		if version == 0 || key == missing {
			return nil, invalid
		}
	}
	config := *c
	config.Signing.Keys = maps.Clone(c.Signing.Keys)
	return &ssoProviderDeletionOrganizationState{owner: owner, config: config}, nil
}

// SSOProviderDeletionOrganizationScope supplies the operator's current native
// bearer and the original admitted provider and cascade. Organization authority
// comes from the selected graph, never a request-controlled organization ID.
type SSOProviderDeletionOrganizationScope struct {
	Authentication organization.Authentication
	Network        netip.Addr
	ProviderID     sso.ProviderID
	CascadeID      organization.CascadeID
	Generation     uint64
}

func (SSOProviderDeletionOrganizationScope) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("reference.SSOProviderDeletionOrganizationScope(redacted)"))
}

func (SSOProviderDeletionOrganizationScope) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}

func (SSOProviderDeletionOrganizationScope) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}

// SSOProviderDeletionOrganizationService delegates all history and receipt
// authority to the existing native owners and joins Reference graph lifetime.
type SSOProviderDeletionOrganizationService struct{ state *storeState }

func (*SSOProviderDeletionOrganizationService) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("reference.SSOProviderDeletionOrganizationService(redacted)"))
}

func (*SSOProviderDeletionOrganizationService) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}

func (*SSOProviderDeletionOrganizationService) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}

// SSOProviderDeletionOrganization returns the selected Go port without I/O.
func (f FeatureSet) SSOProviderDeletionOrganization() (*SSOProviderDeletionOrganizationService, error) {
	if f.state == nil {
		return nil, identity.UnavailableError{}
	}
	f.state.mu.Lock()
	defer f.state.mu.Unlock()
	if f.state.closed || f.state.features == nil || !f.state.features.composed || f.state.features.ssoProviderDeletionOrganization == nil {
		return nil, identity.UnavailableError{}
	}
	return &SSOProviderDeletionOrganizationService{state: f.state}, nil
}

// Retire processes at most one native batch. Revision zero begins retirement;
// repeat exact inputs after an uncertain result. Failed is only for the native
// recovery of a previously proved noncommit.
func (s *SSOProviderDeletionOrganizationService) Retire(ctx context.Context, r SSOProviderDeletionOrganizationScope, revision uint64, failed identity.CommandID) (ssopg.ProviderDeletionOrganizationRetirementResult, error) {
	bounded, owner, done, err := s.enter(ctx, r)
	if err != nil {
		return ssopg.ProviderDeletionOrganizationRetirementResult{}, err
	}
	defer done()
	return owner.RetireProviderOrganizationRoleLinks(bounded, r.ProviderID, r.CascadeID, r.Generation, revision, failed)
}

// Observe reports current progress, not the proof of a historical batch or of
// consumer application. It has no side effects.
func (s *SSOProviderDeletionOrganizationService) Observe(ctx context.Context, r SSOProviderDeletionOrganizationScope) (ssopg.ProviderDeletionOrganizationProgress, error) {
	bounded, owner, done, err := s.enter(ctx, r)
	if err != nil {
		return ssopg.ProviderDeletionOrganizationProgress{}, err
	}
	defer done()
	return owner.ObserveProviderOrganizationRoleRetirement(bounded, r.ProviderID, r.CascadeID, r.Generation)
}

// Apply uses the exact terminal batch receipt retained by the native
// organization store. It applies only the organization consumer; an
// exhausted cursor or caller-supplied receipt is not enough.
func (s *SSOProviderDeletionOrganizationService) Apply(ctx context.Context, r SSOProviderDeletionOrganizationScope, failed identity.CommandID) (ssopg.ProviderDeletionOrganizationConsumerApplicationResult, error) {
	bounded, owner, done, err := s.enter(ctx, r)
	if err != nil {
		return ssopg.ProviderDeletionOrganizationConsumerApplicationResult{}, err
	}
	defer done()
	return owner.ApplyProviderDeletionOrganizationAcknowledgement(bounded, r.ProviderID, r.CascadeID, r.Generation, failed)
}

func (s *SSOProviderDeletionOrganizationService) enter(ctx context.Context, r SSOProviderDeletionOrganizationScope) (context.Context, *ssopg.ProviderService, func(), error) {
	if s == nil || s.state == nil {
		return nil, nil, nil, identity.UnavailableError{}
	}
	bounded, done, err := s.state.enterFeature(ctx, true)
	if err != nil {
		return nil, nil, nil, err
	}
	selected := s.state.features.ssoProviderDeletionOrganization
	if selected == nil || s.state.tenants[string(r.Authentication.TenantID)] == nil {
		done()
		return nil, nil, nil, identity.UnavailableError{}
	}
	owner, err := selected.owner.nativeDeletionOperator(r.Authentication, r.Network, selected.config.Authorization)
	if err == nil {
		owner, err = owner.WithProviderDeletionOrganizationRetirement()
	}
	if err == nil {
		owner, err = owner.WithProviderDeletionOrganizationConsumerApplication(selected.config.Signing)
	}
	if err != nil {
		done()
		return nil, nil, nil, err
	}
	return bounded, owner, done, nil
}
