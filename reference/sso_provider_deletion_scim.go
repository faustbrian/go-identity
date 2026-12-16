package reference

import (
	"context"
	"fmt"
	"maps"
	"net/netip"

	identity "github.com/faustbrian/go-identity"
	organization "github.com/faustbrian/go-organization"
	scim "github.com/faustbrian/go-scim"
	scimpg "github.com/faustbrian/go-scim/postgres"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

// SSOProviderDeletionSCIMConfiguration selects bounded native connection
// retirement and the scim consumer's signed application. It selects no HTTP
// route, worker, credential issuance, scim/organization work or terminalizer.
// Reference supplies its original primary, session reader and execution policy.
type SSOProviderDeletionSCIMConfiguration struct {
	Authorization ssopg.ProviderDeleteAuthorization
	Signing       ssopg.ProviderDeletionSCIMAcknowledgementConfig
	CursorKey     [32]byte
	Limits        scim.Limits
}

func (SSOProviderDeletionSCIMConfiguration) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("reference.SSOProviderDeletionSCIMConfiguration(redacted)"))
}
func (SSOProviderDeletionSCIMConfiguration) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (SSOProviderDeletionSCIMConfiguration) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}

type ssoProviderDeletionSCIMState struct {
	owner      *ssoProviderDeletionState
	config     SSOProviderDeletionSCIMConfiguration
	retirement scimpg.ManagedConnectionServiceConfig
}

func composeSSOProviderDeletionSCIM(c *SSOProviderDeletionSCIMConfiguration, owner *ssoProviderDeletionState) (*ssoProviderDeletionSCIMState, error) {
	if c == nil {
		return nil, nil
	}
	invalid := identity.InvalidInputError{Field: "reference_sso_provider_deletion_scim"}
	var missing identity.LifecycleAcknowledgementEvidenceKey
	if owner == nil || nilServerDependency(c.Authorization) || c.Signing.CurrentKeyVersion == 0 || len(c.Signing.Keys) > 64 || c.Signing.Keys[c.Signing.CurrentKeyVersion] == missing {
		return nil, invalid
	}
	for version, key := range c.Signing.Keys {
		if version == 0 || key == missing {
			return nil, invalid
		}
	}
	retirement := scimpg.ManagedConnectionServiceConfig{Sessions: owner.provider.Sessions,
		Authorization: owner.provider.Authorization, PolicyVersion: owner.provider.PolicyVersion,
		MaximumDuration: owner.provider.MaximumDuration, CursorKey: c.CursorKey, Limits: c.Limits}
	if nilServerDependency(retirement.Authorization) {
		return nil, invalid
	}
	if _, err := scimpg.NewManagedConnectionService(owner.pool, retirement); err != nil {
		return nil, invalid
	}
	config := *c
	config.Signing.Keys = maps.Clone(c.Signing.Keys)
	return &ssoProviderDeletionSCIMState{owner: owner, config: config, retirement: retirement}, nil
}

// SSOProviderDeletionSCIMScope supplies the current native operator bearer and
// exact original deletion generation. Tenant and organization are graph-owned.
type SSOProviderDeletionSCIMScope struct {
	Authentication organization.Authentication
	Network        netip.Addr
	ProviderID     sso.ProviderID
	CascadeID      organization.CascadeID
	Generation     uint64
}

func (SSOProviderDeletionSCIMScope) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("reference.SSOProviderDeletionSCIMScope(redacted)"))
}
func (SSOProviderDeletionSCIMScope) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (SSOProviderDeletionSCIMScope) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}

// SSOProviderDeletionSCIMService borrows the graph lifetime and delegates all
// progress, exact replay and receipt authority to the existing native owner.
type SSOProviderDeletionSCIMService struct{ state *storeState }

func (*SSOProviderDeletionSCIMService) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("reference.SSOProviderDeletionSCIMService(redacted)"))
}
func (*SSOProviderDeletionSCIMService) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (*SSOProviderDeletionSCIMService) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}

// SSOProviderDeletionSCIM returns the explicitly selected Go-only port without I/O.
func (f FeatureSet) SSOProviderDeletionSCIM() (*SSOProviderDeletionSCIMService, error) {
	if f.state == nil {
		return nil, identity.UnavailableError{}
	}
	f.state.mu.Lock()
	defer f.state.mu.Unlock()
	if f.state.closed || f.state.features == nil || !f.state.features.composed || f.state.features.ssoProviderDeletionSCIM == nil {
		return nil, identity.UnavailableError{}
	}
	return &SSOProviderDeletionSCIMService{state: f.state}, nil
}

// Settle processes one native page of at most 64 exact connections. Configured
// or unmanaged connections block; they are not skipped or erased. Forward the
// original query unchanged for checkpoint recovery. A terminal committed page
// signs and applies only scim, never the other eight admitted consumers.
func (s *SSOProviderDeletionSCIMService) Settle(ctx context.Context, r SSOProviderDeletionSCIMScope, query ssopg.ProviderDeletionSCIMSettlementQuery) (ssopg.ProviderDeletionSCIMSettlementResult, error) {
	bounded, owner, done, err := s.enter(ctx, r)
	if err != nil {
		return ssopg.ProviderDeletionSCIMSettlementResult{}, err
	}
	defer done()
	return owner.SettleProviderDeletionSCIMBatch(bounded, r.ProviderID, r.CascadeID, r.Generation, query)
}

// RetireConnection reconciles one exact blocked managed retirement. Repeat the
// original connection and version after uncertainty; failed selects only an
// authoritatively proved noncommit. This never advances a batch checkpoint.
func (s *SSOProviderDeletionSCIMService) RetireConnection(ctx context.Context, r SSOProviderDeletionSCIMScope, connection scim.ConnectionID, version uint64, failed identity.CommandID) (identity.CommandResult, error) {
	bounded, owner, done, err := s.enter(ctx, r)
	if err != nil {
		return identity.CommandResult{}, err
	}
	defer done()
	return owner.RetireProviderSCIMConnection(bounded, r.ProviderID, r.CascadeID, r.Generation, connection, version, failed)
}

func (s *SSOProviderDeletionSCIMService) enter(ctx context.Context, r SSOProviderDeletionSCIMScope) (context.Context, *ssopg.ProviderService, func(), error) {
	if s == nil || s.state == nil {
		return nil, nil, nil, identity.UnavailableError{}
	}
	bounded, done, err := s.state.enterFeature(ctx, true)
	if err != nil {
		return nil, nil, nil, err
	}
	selected := s.state.features.ssoProviderDeletionSCIM
	if selected == nil || s.state.tenants[string(r.Authentication.TenantID)] == nil {
		done()
		return nil, nil, nil, identity.UnavailableError{}
	}
	owner, err := selected.owner.nativeDeletionOperator(r.Authentication, r.Network, selected.config.Authorization)
	if err == nil {
		owner, err = owner.WithProviderDeletionSCIMRetirement(selected.retirement)
	}
	if err == nil {
		owner, err = owner.WithProviderDeletionSCIMConsumerApplication(selected.config.Signing)
	}
	if err != nil {
		done()
		return nil, nil, nil, err
	}
	return bounded, owner, done, nil
}
