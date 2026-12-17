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

// SSOProviderDeletionAuthorizationConfiguration selects only application of the
// native authorization consumer. Co-select SSOProviderDeletionOrganization for
// its retained proof-verification keys. The deployment owns current operator
// policy and retained signing keys. No cache, epoch writer or worker is selected.
type SSOProviderDeletionAuthorizationConfiguration struct {
	Authorization ssopg.ProviderDeleteAuthorization
	Signing       ssopg.ProviderDeletionAuthorizationAcknowledgementConfig
}

func (SSOProviderDeletionAuthorizationConfiguration) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("reference.SSOProviderDeletionAuthorizationConfiguration(redacted)"))
}
func (SSOProviderDeletionAuthorizationConfiguration) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (SSOProviderDeletionAuthorizationConfiguration) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}

type ssoProviderDeletionAuthorizationState struct {
	owner  *ssoProviderDeletionOrganizationState
	config SSOProviderDeletionAuthorizationConfiguration
}

func composeSSOProviderDeletionAuthorization(c *SSOProviderDeletionAuthorizationConfiguration, owner *ssoProviderDeletionOrganizationState) (*ssoProviderDeletionAuthorizationState, error) {
	if c == nil {
		return nil, nil
	}
	invalid := identity.InvalidInputError{Field: "reference_sso_provider_deletion_authorization"}
	var missing identity.LifecycleAcknowledgementEvidenceKey
	if owner == nil || owner.owner == nil || nilServerDependency(c.Authorization) || c.Signing.CurrentKeyVersion == 0 ||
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
	return &ssoProviderDeletionAuthorizationState{owner: owner, config: config}, nil
}

// SSOProviderDeletionAuthorizationScope carries the current native bearer and
// original admitted deletion. Organization authority comes from the graph.
type SSOProviderDeletionAuthorizationScope struct {
	Authentication organization.Authentication
	Network        netip.Addr
	ProviderID     sso.ProviderID
	CascadeID      organization.CascadeID
	Generation     uint64
}

func (SSOProviderDeletionAuthorizationScope) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("reference.SSOProviderDeletionAuthorizationScope(redacted)"))
}
func (SSOProviderDeletionAuthorizationScope) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (SSOProviderDeletionAuthorizationScope) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}

// SSOProviderDeletionAuthorizationService delegates settlement authority to
// native SSO and joins the existing Reference graph lifetime.
type SSOProviderDeletionAuthorizationService struct{ state *storeState }

func (*SSOProviderDeletionAuthorizationService) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("reference.SSOProviderDeletionAuthorizationService(redacted)"))
}
func (*SSOProviderDeletionAuthorizationService) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (*SSOProviderDeletionAuthorizationService) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}

// SSOProviderDeletionAuthorization returns the explicitly selected Go port
// without I/O. Installed schema alone does not select this capability.
func (f FeatureSet) SSOProviderDeletionAuthorization() (*SSOProviderDeletionAuthorizationService, error) {
	if f.state == nil {
		return nil, identity.UnavailableError{}
	}
	f.state.mu.Lock()
	defer f.state.mu.Unlock()
	if f.state.closed || f.state.features == nil || !f.state.features.composed || f.state.features.ssoProviderDeletionAuthorization == nil {
		return nil, identity.UnavailableError{}
	}
	return &SSOProviderDeletionAuthorizationService{state: f.state}, nil
}

// Apply requires the native signed applied organization acknowledgement and
// exact exhausted role-retirement receipt. It applies only authorization, never
// authorization/valkey, subject epochs or another consumer. Repeat exact inputs
// after an uncertain reply; failed selects only a native proved noncommit.
func (s *SSOProviderDeletionAuthorizationService) Apply(ctx context.Context, r SSOProviderDeletionAuthorizationScope, failed identity.CommandID) (ssopg.ProviderDeletionAuthorizationConsumerApplicationResult, error) {
	var out ssopg.ProviderDeletionAuthorizationConsumerApplicationResult
	if s == nil || s.state == nil {
		return out, identity.UnavailableError{}
	}
	bounded, done, err := s.state.enterFeature(ctx, true)
	if err != nil {
		return out, err
	}
	defer done()
	selected := s.state.features.ssoProviderDeletionAuthorization
	if selected == nil || s.state.tenants[string(r.Authentication.TenantID)] == nil {
		return out, identity.UnavailableError{}
	}
	owner, err := selected.owner.owner.nativeDeletionOperator(r.Authentication, r.Network, selected.config.Authorization)
	if err != nil {
		return out, err
	}
	// The native authorization owner verifies the original organization proof;
	// this selection neither retires roles nor applies organization itself.
	owner, err = owner.WithProviderDeletionOrganizationConsumerApplication(selected.owner.config.Signing)
	if err != nil {
		return out, err
	}
	owner, err = owner.WithProviderDeletionAuthorizationConsumerApplication(selected.config.Signing)
	if err != nil {
		return out, err
	}
	return owner.ApplyProviderDeletionAuthorizationAcknowledgement(bounded, r.ProviderID, r.CascadeID, r.Generation, failed)
}
