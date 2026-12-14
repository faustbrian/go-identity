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

// SSOProviderDeletionAuditConfiguration explicitly selects two native Go
// operations for the original pending deletion. The operator policies and
// keyring are trusted deployment inputs, never selected by a request.
// Neither operation completes the cascade; no HTTP route or worker is added.
type SSOProviderDeletionAuditConfiguration struct {
	AcknowledgementPolicy ssopg.ProviderDeleteAuthorization
	ApplicationPolicy     ssopg.ProviderDeleteAuthorization
	Signing               ssopg.ProviderDeletionAuditAcknowledgementConfig
}

func (SSOProviderDeletionAuditConfiguration) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("reference.SSOProviderDeletionAuditConfiguration(redacted)"))
}

func (SSOProviderDeletionAuditConfiguration) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}

func (SSOProviderDeletionAuditConfiguration) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}

type ssoProviderDeletionAuditState struct {
	owner  *ssoProviderDeletionState
	config SSOProviderDeletionAuditConfiguration
}

func composeSSOProviderDeletionAudit(c *SSOProviderDeletionAuditConfiguration, owner *ssoProviderDeletionState) (*ssoProviderDeletionAuditState, error) {
	if c == nil {
		return nil, nil
	}
	invalid := identity.InvalidInputError{Field: "reference_sso_provider_deletion_audit"}
	var missing identity.LifecycleAcknowledgementEvidenceKey
	if owner == nil || nilServerDependency(c.AcknowledgementPolicy) || nilServerDependency(c.ApplicationPolicy) ||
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
	return &ssoProviderDeletionAuditState{owner: owner, config: config}, nil
}

// SSOProviderDeletionAuditRequest supplies the independent operator's current
// native authentication and the exact original admitted provider and
// cascade. FailedCommandID is reserved for native proven-noncommit recovery.
type SSOProviderDeletionAuditRequest struct {
	Authentication  organization.Authentication
	Network         netip.Addr
	ProviderID      sso.ProviderID
	CascadeID       organization.CascadeID
	Generation      uint64
	FailedCommandID identity.CommandID
}

func (SSOProviderDeletionAuditRequest) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("reference.SSOProviderDeletionAuditRequest(redacted)"))
}

func (SSOProviderDeletionAuditRequest) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}

func (SSOProviderDeletionAuditRequest) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}

// SSOProviderDeletionAuditService owns neither the audit ledger nor cascade
// authority. Calls delegate to the native transaction owners under the
// initialized Reference graph's bounded lifetime.
type SSOProviderDeletionAuditService struct{ state *storeState }

func (*SSOProviderDeletionAuditService) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("reference.SSOProviderDeletionAuditService(redacted)"))
}

func (*SSOProviderDeletionAuditService) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}

func (*SSOProviderDeletionAuditService) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}

// SSOProviderDeletionAudit returns the selected Go port without I/O.
func (f FeatureSet) SSOProviderDeletionAudit() (*SSOProviderDeletionAuditService, error) {
	if f.state == nil {
		return nil, identity.UnavailableError{}
	}
	f.state.mu.Lock()
	defer f.state.mu.Unlock()
	if f.state.closed || f.state.features == nil || !f.state.features.composed || f.state.features.ssoProviderDeletionAudit == nil {
		return nil, identity.UnavailableError{}
	}
	return &SSOProviderDeletionAuditService{state: f.state}, nil
}

// Acknowledge records the audit owner's original signed proof. It does not
// apply that proof to the provider's consumer ledger.
func (s *SSOProviderDeletionAuditService) Acknowledge(ctx context.Context, r SSOProviderDeletionAuditRequest) (ssopg.ProviderDeletionAuditAcknowledgementResult, error) {
	bounded, owner, done, err := s.enter(ctx, r, false)
	if err != nil {
		return ssopg.ProviderDeletionAuditAcknowledgementResult{}, err
	}
	defer done()
	return owner.AcknowledgeProviderDeletionAudit(bounded, r.ProviderID, r.CascadeID, r.Generation, r.FailedCommandID)
}

// Apply reads and verifies the already retained acknowledgement through the
// native provider owner and applies only the audit consumer. It accepts no
// caller-supplied receipt and never reports cascade completion.
func (s *SSOProviderDeletionAuditService) Apply(ctx context.Context, r SSOProviderDeletionAuditRequest) (ssopg.ProviderDeletionAuditConsumerApplicationResult, error) {
	bounded, owner, done, err := s.enter(ctx, r, true)
	if err != nil {
		return ssopg.ProviderDeletionAuditConsumerApplicationResult{}, err
	}
	defer done()
	return owner.ApplyProviderDeletionAuditAcknowledgement(bounded, r.ProviderID, r.CascadeID, r.Generation, r.FailedCommandID)
}

func (s *SSOProviderDeletionAuditService) enter(ctx context.Context, r SSOProviderDeletionAuditRequest, application bool) (context.Context, *ssopg.ProviderService, func(), error) {
	if s == nil || s.state == nil {
		return nil, nil, nil, identity.UnavailableError{}
	}
	bounded, done, err := s.state.enterFeature(ctx, true)
	if err != nil {
		return nil, nil, nil, err
	}
	selected := s.state.features.ssoProviderDeletionAudit
	if selected == nil || s.state.tenants[string(r.Authentication.TenantID)] == nil {
		done()
		return nil, nil, nil, identity.UnavailableError{}
	}
	policy := selected.config.AcknowledgementPolicy
	if application {
		policy = selected.config.ApplicationPolicy
	}
	owner, err := selected.owner.nativeAuditOperator(r.Authentication, r.Network, policy, selected.config.Signing)
	if err != nil {
		done()
		return nil, nil, nil, err
	}
	return bounded, owner, done, nil
}
