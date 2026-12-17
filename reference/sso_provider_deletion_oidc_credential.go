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

// SSOProviderDeletionOIDCCredentialConfiguration explicitly selects native
// first-credential retirement and signed sso consumer acknowledgement for a
// deleted, never-enabled static OIDC provider. Policies and retained signing
// keys are deployment-owned. This selects no route, worker or finalizer.
type SSOProviderDeletionOIDCCredentialConfiguration struct {
	RetirementPolicy      ssopg.ProviderDeleteAuthorization
	AcknowledgementPolicy ssopg.ProviderDeleteAuthorization
	Signing               ssopg.ProviderDeletionSSOAcknowledgementConfig
}

func (SSOProviderDeletionOIDCCredentialConfiguration) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("reference.SSOProviderDeletionOIDCCredentialConfiguration(redacted)"))
}
func (SSOProviderDeletionOIDCCredentialConfiguration) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (SSOProviderDeletionOIDCCredentialConfiguration) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}

type ssoProviderDeletionOIDCCredentialState struct {
	owner  *ssoProviderDeletionState
	config SSOProviderDeletionOIDCCredentialConfiguration
}

func composeSSOProviderDeletionOIDCCredential(c *SSOProviderDeletionOIDCCredentialConfiguration, owner *ssoProviderDeletionState) (*ssoProviderDeletionOIDCCredentialState, error) {
	if c == nil {
		return nil, nil
	}
	invalid := identity.InvalidInputError{Field: "reference_sso_provider_deletion_oidc_credential"}
	var missing identity.LifecycleAcknowledgementEvidenceKey
	if owner == nil || nilServerDependency(c.RetirementPolicy) || nilServerDependency(c.AcknowledgementPolicy) ||
		c.Signing.CurrentKeyVersion == 0 || c.Signing.Keys[c.Signing.CurrentKeyVersion] == missing || len(c.Signing.Keys) > 64 {
		return nil, invalid
	}
	for version, key := range c.Signing.Keys {
		if version == 0 || key == missing {
			return nil, invalid
		}
	}
	config := *c
	config.Signing.Keys = maps.Clone(c.Signing.Keys)
	return &ssoProviderDeletionOIDCCredentialState{owner: owner, config: config}, nil
}

// SSOProviderDeletionOIDCCredentialScope names the original admitted deletion
// and the current native bearer. Tenant, organization, policy and request-key
// history remain owned by the original Reference deletion graph.
type SSOProviderDeletionOIDCCredentialScope struct {
	Authentication organization.Authentication
	Network        netip.Addr
	ProviderID     sso.ProviderID
	CascadeID      organization.CascadeID
	Generation     uint64
}

func (SSOProviderDeletionOIDCCredentialScope) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("reference.SSOProviderDeletionOIDCCredentialScope(redacted)"))
}
func (SSOProviderDeletionOIDCCredentialScope) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (SSOProviderDeletionOIDCCredentialScope) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}

// SSOProviderDeletionOIDCCredentialService borrows the initialized graph's
// bounded lifetime and delegates all credential and proof ownership to SSO.
type SSOProviderDeletionOIDCCredentialService struct{ state *storeState }

func (*SSOProviderDeletionOIDCCredentialService) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("reference.SSOProviderDeletionOIDCCredentialService(redacted)"))
}
func (*SSOProviderDeletionOIDCCredentialService) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (*SSOProviderDeletionOIDCCredentialService) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}

// SSOProviderDeletionOIDCCredential returns the explicitly selected Go port
// without I/O. Installed schema alone never selects this capability.
func (f FeatureSet) SSOProviderDeletionOIDCCredential() (*SSOProviderDeletionOIDCCredentialService, error) {
	if f.state == nil {
		return nil, identity.UnavailableError{}
	}
	f.state.mu.Lock()
	defer f.state.mu.Unlock()
	if f.state.closed || f.state.features == nil || !f.state.features.composed || f.state.features.ssoProviderDeletionOIDCCredential == nil {
		return nil, identity.UnavailableError{}
	}
	return &SSOProviderDeletionOIDCCredentialService{state: f.state}, nil
}

// Retire erases only the native initial credential at the original disabled
// registration/rotation/deletion versions. Rotation is its committed native
// command ID. Repeat identical inputs after an unknown commit; failed names
// only an exact proved noncommit. Consumer states remain unchanged.
func (s *SSOProviderDeletionOIDCCredentialService) Retire(ctx context.Context, r SSOProviderDeletionOIDCCredentialScope, rotation, failed identity.CommandID) (identity.CommandResult, error) {
	bounded, selected, done, err := s.enter(ctx, r)
	if err != nil {
		return identity.CommandResult{}, err
	}
	defer done()
	owner, err := selected.owner.nativeDeletionOperator(r.Authentication, r.Network, selected.config.RetirementPolicy)
	if err != nil {
		return identity.CommandResult{}, err
	}
	return owner.RetireProviderOIDCCredential(bounded, r.ProviderID, r.CascadeID, r.Generation, rotation, failed)
}

// Acknowledge authenticates the retained committed retirement and applies its
// signed proof only to sso. Missing native provenance is an error, never proof
// of absence or cascade completion. Failed retains native noncommit semantics.
func (s *SSOProviderDeletionOIDCCredentialService) Acknowledge(ctx context.Context, r SSOProviderDeletionOIDCCredentialScope, rotation, retirement, failed identity.CommandID) (ssopg.ProviderDeletionSSOOIDCAcknowledgementResult, error) {
	bounded, selected, done, err := s.enter(ctx, r)
	if err != nil {
		return ssopg.ProviderDeletionSSOOIDCAcknowledgementResult{}, err
	}
	defer done()
	owner, err := selected.owner.nativeDeletionOperator(r.Authentication, r.Network, selected.config.AcknowledgementPolicy)
	if err == nil {
		owner, err = owner.WithProviderDeletionSSOOIDCAcknowledgement(selected.config.Signing)
	}
	if err != nil {
		return ssopg.ProviderDeletionSSOOIDCAcknowledgementResult{}, err
	}
	return owner.ApplyProviderDeletionSSOOIDCAcknowledgement(bounded, r.ProviderID, r.CascadeID, r.Generation, rotation, retirement, failed)
}

func (s *SSOProviderDeletionOIDCCredentialService) enter(ctx context.Context, r SSOProviderDeletionOIDCCredentialScope) (context.Context, *ssoProviderDeletionOIDCCredentialState, func(), error) {
	if s == nil || s.state == nil {
		return nil, nil, nil, identity.UnavailableError{}
	}
	bounded, done, err := s.state.enterFeature(ctx, true)
	if err != nil {
		return nil, nil, nil, err
	}
	selected := s.state.features.ssoProviderDeletionOIDCCredential
	if selected == nil || selected.owner == nil || s.state.features.ssoProviderDeletion != selected.owner || s.state.tenants[string(r.Authentication.TenantID)] == nil {
		done()
		return nil, nil, nil, identity.UnavailableError{}
	}
	if r.Authentication.TenantID != selected.owner.scope.TenantID || !r.Network.IsValid() {
		done()
		return nil, nil, nil, sso.ErrForbidden
	}
	return bounded, selected, done, nil
}
