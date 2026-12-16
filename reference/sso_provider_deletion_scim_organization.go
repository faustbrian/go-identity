package reference

import (
	"context"
	"fmt"

	identity "github.com/faustbrian/go-identity"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	scim "github.com/faustbrian/go-scim"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

// SSOProviderDeletionSCIMOrganizationConfiguration selects only the retained
// directory-grant consumer. It neither selects the core SCIM consumer nor
// finalizes a provider. Reference supplies the primary, sessions and executor.
type SSOProviderDeletionSCIMOrganizationConfiguration struct {
	Authorization ssopg.ProviderDeleteAuthorization
	Signing       ssopg.ProviderDeletionSCIMAcknowledgementConfig
	CursorKey     [32]byte
	Limits        scim.Limits
}

func (SSOProviderDeletionSCIMOrganizationConfiguration) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("reference.SSOProviderDeletionSCIMOrganizationConfiguration(redacted)"))
}
func (SSOProviderDeletionSCIMOrganizationConfiguration) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (SSOProviderDeletionSCIMOrganizationConfiguration) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}

type ssoProviderDeletionSCIMOrganizationState struct {
	// Reuse native retirement configuration validation and detached key custody,
	// without installing the core SCIM consumer in the selected graph.
	retirement *ssoProviderDeletionSCIMState
}

func composeSSOProviderDeletionSCIMOrganization(c *SSOProviderDeletionSCIMOrganizationConfiguration, owner *ssoProviderDeletionState) (*ssoProviderDeletionSCIMOrganizationState, error) {
	if c == nil {
		return nil, nil
	}
	retirement, err := composeSSOProviderDeletionSCIM(&SSOProviderDeletionSCIMConfiguration{
		Authorization: c.Authorization, Signing: c.Signing, CursorKey: c.CursorKey, Limits: c.Limits,
	}, owner)
	if err != nil {
		return nil, identity.InvalidInputError{Field: "reference_sso_provider_deletion_scim_organization"}
	}
	return &ssoProviderDeletionSCIMOrganizationState{retirement: retirement}, nil
}

// SSOProviderDeletionSCIMOrganizationService borrows the Reference graph and
// delegates exact-target retirement and command recovery to native owners.
type SSOProviderDeletionSCIMOrganizationService struct{ state *storeState }

func (*SSOProviderDeletionSCIMOrganizationService) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("reference.SSOProviderDeletionSCIMOrganizationService(redacted)"))
}
func (*SSOProviderDeletionSCIMOrganizationService) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (*SSOProviderDeletionSCIMOrganizationService) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}

// SSOProviderDeletionSCIMOrganization returns the selected Go-only consumer.
// Construction performs no I/O and exposes no new HTTP or worker surface.
func (f FeatureSet) SSOProviderDeletionSCIMOrganization() (*SSOProviderDeletionSCIMOrganizationService, error) {
	if f.state == nil {
		return nil, identity.UnavailableError{}
	}
	f.state.mu.Lock()
	defer f.state.mu.Unlock()
	if f.state.closed || f.state.features == nil || !f.state.features.composed || f.state.features.ssoProviderDeletionSCIMOrganization == nil {
		return nil, identity.UnavailableError{}
	}
	return &SSOProviderDeletionSCIMOrganizationService{state: f.state}, nil
}

// Observe returns at most limit (1..64) exact active contributions, teams first.
// Empty observations are not exhaustion proofs. Re-observe after each committed
// retirement; there is no independent cursor or progress authority.
func (s *SSOProviderDeletionSCIMOrganizationService) Observe(ctx context.Context, r SSOProviderDeletionSCIMScope, limit uint16) (organizationpg.SSOProviderDirectoryInventoryPage, error) {
	bounded, owner, done, err := s.enter(ctx, r)
	if err != nil {
		return organizationpg.SSOProviderDirectoryInventoryPage{}, err
	}
	defer done()
	return owner.ObserveProviderSCIMDirectoryWork(bounded, r.ProviderID, r.CascadeID, r.Generation, limit)
}

// PrepareMembershipTarget resolves native connection/resource versions for an
// observed membership contribution. It grants no removal authority.
func (s *SSOProviderDeletionSCIMOrganizationService) PrepareMembershipTarget(ctx context.Context, r SSOProviderDeletionSCIMScope, target organizationpg.SSOProviderDirectoryMembershipInventoryTarget) (ssopg.ProviderDeletionSCIMMembershipTarget, error) {
	bounded, owner, done, err := s.enter(ctx, r)
	if err != nil {
		return ssopg.ProviderDeletionSCIMMembershipTarget{}, err
	}
	defer done()
	return owner.PrepareProviderSCIMMembershipTarget(bounded, r.ProviderID, r.CascadeID, r.Generation, target)
}

// RetireMembershipGrant withdraws exactly one retained grant without removing
// effective membership. The native owner checks the independent survivor or
// obsolete incarnation. Repeat identical target and failed arguments on retry.
func (s *SSOProviderDeletionSCIMOrganizationService) RetireMembershipGrant(ctx context.Context, r SSOProviderDeletionSCIMScope, target ssopg.ProviderDeletionSCIMMembershipGrantTarget, failed identity.CommandID) (identity.CommandResult, error) {
	bounded, owner, done, err := s.enter(ctx, r)
	if err != nil {
		return identity.CommandResult{}, err
	}
	defer done()
	return owner.RetireProviderSCIMMembershipGrant(bounded, r.ProviderID, r.CascadeID, r.Generation, target, failed)
}

// RemoveMembership removes an ordinary last-source membership only under the
// retained managed RemoveMembership policy. Local and independent grants block
// it. Retry the original prepared target, never a newly observed incarnation.
func (s *SSOProviderDeletionSCIMOrganizationService) RemoveMembership(ctx context.Context, r SSOProviderDeletionSCIMScope, target ssopg.ProviderDeletionSCIMMembershipTarget, failed identity.CommandID) (identity.CommandResult, error) {
	bounded, owner, done, err := s.enter(ctx, r)
	if err != nil {
		return identity.CommandResult{}, err
	}
	defer done()
	return owner.RemoveProviderSCIMMembership(bounded, r.ProviderID, r.CascadeID, r.Generation, target, failed)
}

// RetireMembershipSource withdraws an exact managed contribution under its
// retained removal policy while another current grant remains. Unlike grant
// retirement, this uses the prepared native connection/resource versions. The
// native owner refuses last-source removal and preserves local membership.
func (s *SSOProviderDeletionSCIMOrganizationService) RetireMembershipSource(ctx context.Context, r SSOProviderDeletionSCIMScope, target ssopg.ProviderDeletionSCIMMembershipTarget, failed identity.CommandID) (identity.CommandResult, error) {
	bounded, owner, done, err := s.enter(ctx, r)
	if err != nil {
		return identity.CommandResult{}, err
	}
	defer done()
	return owner.RetireProviderSCIMMembershipSource(bounded, r.ProviderID, r.CascadeID, r.Generation, target, failed)
}

// RetireTeamGrant withdraws only an exact retained directory team contribution,
// preserving local grants and provenance. Repeat the original target on retry.
func (s *SSOProviderDeletionSCIMOrganizationService) RetireTeamGrant(ctx context.Context, r SSOProviderDeletionSCIMScope, target ssopg.ProviderDeletionSCIMDirectoryTeamTarget, failed identity.CommandID) (identity.CommandResult, error) {
	bounded, owner, done, err := s.enter(ctx, r)
	if err != nil {
		return identity.CommandResult{}, err
	}
	defer done()
	return owner.RetireProviderSCIMDirectoryTeamGrant(bounded, r.ProviderID, r.CascadeID, r.Generation, target, failed)
}

// Acknowledge applies only scim/organization after both authoritative grant
// tails are empty under the native writer lock. It performs no cleanup itself.
// Unknown outcomes require identical arguments; failed is a proved noncommit.
func (s *SSOProviderDeletionSCIMOrganizationService) Acknowledge(ctx context.Context, r SSOProviderDeletionSCIMScope, failed identity.CommandID) (ssopg.ProviderDeletionSCIMOrganizationConsumerApplicationResult, error) {
	bounded, owner, done, err := s.enter(ctx, r)
	if err != nil {
		return ssopg.ProviderDeletionSCIMOrganizationConsumerApplicationResult{}, err
	}
	defer done()
	return owner.ApplyProviderDeletionSCIMOrganizationAcknowledgement(bounded, r.ProviderID, r.CascadeID, r.Generation, failed)
}

func (s *SSOProviderDeletionSCIMOrganizationService) enter(ctx context.Context, r SSOProviderDeletionSCIMScope) (context.Context, *ssopg.ProviderService, func(), error) {
	if s == nil || s.state == nil {
		return nil, nil, nil, identity.UnavailableError{}
	}
	bounded, done, err := s.state.enterFeature(ctx, true)
	if err != nil {
		return nil, nil, nil, err
	}
	selected := s.state.features.ssoProviderDeletionSCIMOrganization
	if selected == nil || s.state.tenants[string(r.Authentication.TenantID)] == nil {
		done()
		return nil, nil, nil, identity.UnavailableError{}
	}
	retirement := selected.retirement
	owner, err := retirement.owner.nativeDeletionOperator(r.Authentication, r.Network, retirement.config.Authorization)
	if err == nil {
		owner, err = owner.WithProviderDeletionSCIMRetirement(retirement.retirement)
	}
	if err == nil {
		owner, err = owner.WithProviderDeletionSCIMOrganizationConsumerApplication(retirement.config.Signing)
	}
	if err != nil {
		done()
		return nil, nil, nil, err
	}
	return bounded, owner, done, nil
}
