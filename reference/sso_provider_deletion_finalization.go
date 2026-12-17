package reference

import (
	"context"
	"fmt"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

// SSOProviderDeletionFinalizationConfiguration explicitly selects the native
// generation-one never-enabled static OIDC finalizer. Authorization is the
// deployment-owned current settlement policy. All nine proof verifiers and
// projection identities come from the already selected original owner graph,
// never this configuration or a request. Install both native settlement schema
// phases first. Selection performs no I/O and starts no HTTP route or worker.
type SSOProviderDeletionFinalizationConfiguration struct {
	Authorization ssopg.ProviderDeleteAuthorization
}

func (SSOProviderDeletionFinalizationConfiguration) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("reference.SSOProviderDeletionFinalizationConfiguration(redacted)"))
}
func (SSOProviderDeletionFinalizationConfiguration) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (SSOProviderDeletionFinalizationConfiguration) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}

type ssoProviderDeletionFinalizationOwners struct {
	deletion           *ssoProviderDeletionState
	sessions           *ssoProviderDeletionSessionState
	sessionCache       *ssoProviderDeletionSessionCacheState
	audit              *ssoProviderDeletionAuditState
	organization       *ssoProviderDeletionOrganizationState
	authorization      *ssoProviderDeletionAuthorizationState
	authorizationCache *ssoProviderDeletionAuthorizationCacheState
	scim               *ssoProviderDeletionSCIMState
	scimOrganization   *ssoProviderDeletionSCIMOrganizationState
	oidc               *ssoProviderDeletionOIDCCredentialState
}

type ssoProviderDeletionFinalizationState struct {
	config SSOProviderDeletionFinalizationConfiguration
	owners ssoProviderDeletionFinalizationOwners
}

func composeSSOProviderDeletionFinalization(c *SSOProviderDeletionFinalizationConfiguration, f *featureState) (*ssoProviderDeletionFinalizationState, error) {
	if c == nil {
		return nil, nil
	}
	invalid := identity.InvalidInputError{Field: "reference_sso_provider_deletion_finalization"}
	if f == nil || nilServerDependency(c.Authorization) {
		return nil, invalid
	}
	selected := &ssoProviderDeletionFinalizationState{config: *c, owners: ssoProviderDeletionFinalizationOwners{
		deletion: f.ssoProviderDeletion, sessions: f.ssoProviderDeletionSession,
		sessionCache: f.ssoProviderDeletionSessionCache, audit: f.ssoProviderDeletionAudit,
		organization: f.ssoProviderDeletionOrganization, authorization: f.ssoProviderDeletionAuthorization,
		authorizationCache: f.ssoProviderDeletionAuthorizationCache, scim: f.ssoProviderDeletionSCIM,
		scimOrganization: f.ssoProviderDeletionSCIMOrganization, oidc: f.ssoProviderDeletionOIDCCredential,
	}}
	if !selected.matchesOwners(f) {
		return nil, invalid
	}
	return selected, nil
}

func (s *ssoProviderDeletionFinalizationState) matchesOwners(f *featureState) bool {
	if s == nil || f == nil {
		return false
	}
	o := s.owners
	if o.deletion == nil || o.sessions == nil || o.sessionCache == nil || o.audit == nil ||
		o.organization == nil || o.authorization == nil || o.authorizationCache == nil ||
		o.scim == nil || o.scimOrganization == nil || o.scimOrganization.retirement == nil || o.oidc == nil {
		return false
	}
	if f.ssoProviderDeletion != o.deletion || f.ssoProviderDeletionSession != o.sessions ||
		f.ssoProviderDeletionSessionCache != o.sessionCache || f.ssoProviderDeletionAudit != o.audit ||
		f.ssoProviderDeletionOrganization != o.organization || f.ssoProviderDeletionAuthorization != o.authorization ||
		f.ssoProviderDeletionAuthorizationCache != o.authorizationCache || f.ssoProviderDeletionSCIM != o.scim ||
		f.ssoProviderDeletionSCIMOrganization != o.scimOrganization || f.ssoProviderDeletionOIDCCredential != o.oidc {
		return false
	}
	if o.sessions.owner != o.deletion || o.sessions.login == nil || o.audit.owner != o.deletion ||
		o.organization.owner != o.deletion || o.authorization.owner != o.organization ||
		o.authorizationCache.owner != o.authorization || o.scim.owner != o.deletion ||
		o.scimOrganization.retirement.owner != o.deletion || o.oidc.owner != o.deletion {
		return false
	}
	return o.sessionCache.sessions == o.sessions && o.sessionCache.apply &&
		f.session != nil && f.session.cache != nil && o.sessionCache.cache == f.session.cache
}

// SSOProviderDeletionFinalizationService borrows the initialized Reference
// lifetime. The native transaction owner alone may produce Deleted and its
// terminal event; Reference retains no parallel completion or proof authority.
type SSOProviderDeletionFinalizationService struct {
	state *storeState
}

func (*SSOProviderDeletionFinalizationService) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("reference.SSOProviderDeletionFinalizationService(redacted)"))
}
func (*SSOProviderDeletionFinalizationService) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (*SSOProviderDeletionFinalizationService) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}

// SSOProviderDeletionFinalization exposes only the explicitly selected Go port.
// Installed schema or selection of individual consumers does not select it.
func (f FeatureSet) SSOProviderDeletionFinalization() (*SSOProviderDeletionFinalizationService, error) {
	if f.state == nil {
		return nil, identity.UnavailableError{}
	}
	f.state.mu.Lock()
	defer f.state.mu.Unlock()
	features := f.state.features
	if f.state.closed || features == nil || !features.composed || features.ssoProviderDeletionFinalization == nil ||
		!features.ssoProviderDeletionFinalization.matchesOwners(features) {
		return nil, identity.UnavailableError{}
	}
	return &SSOProviderDeletionFinalizationService{state: f.state}, nil
}

// Settle verifies the original nine native applications under current native
// admission, holds and the original deadline. ExpectedVersion is the original
// pending provider version, not a successor or renewed deadline. Unknown COMMIT
// requires identical arguments; failed names only an exact proved noncommit.
// No proof, receipt, checkpoint, projection, or completion flag is accepted.
func (s *SSOProviderDeletionFinalizationService) Settle(ctx context.Context, r SSOProviderDeletionSessionScope, expectedVersion uint64, failed identity.CommandID) (ssopg.ProviderDeletionSettlementResult, error) {
	var out ssopg.ProviderDeletionSettlementResult
	if s == nil || s.state == nil {
		return out, identity.UnavailableError{}
	}
	bounded, done, err := s.state.enterFeature(ctx, true)
	if err != nil {
		return out, err
	}
	defer done()
	f := s.state.features
	selected := f.ssoProviderDeletionFinalization
	if selected == nil || !selected.matchesOwners(f) || s.state.tenants[string(r.Authentication.TenantID)] == nil {
		return out, identity.UnavailableError{}
	}
	o := selected.owners
	// Session-cache transport is published by Initialize, after composition.
	// Structural selection must precede that publication; actual use cannot.
	if o.sessionCache.cache.native == nil {
		return out, identity.UnavailableError{}
	}
	if r.Authentication.TenantID != o.deletion.scope.TenantID || !r.Network.IsValid() {
		return out, sso.ErrForbidden
	}
	if provider := o.deletion.scope.SessionProviderID; provider != "" && r.ProviderID != provider {
		return out, sso.ErrForbidden
	}
	owner, err := o.deletion.nativeDeletionOperator(r.Authentication, r.Network, selected.config.Authorization)
	if err != nil {
		return out, err
	}
	// This is the native composition order from go-sso/postgres'
	// provider_deletion_settlement_native_integration_test.go. Every verifier
	// reuses the already snapshotted producer's exact retained key custody.
	for _, option := range []func(*ssopg.ProviderService) (*ssopg.ProviderService, error){
		(*ssopg.ProviderService).WithProviderDeletionSessionSourceManifest,
		(*ssopg.ProviderService).WithProviderDeletionSessionSettlement,
		func(s *ssopg.ProviderService) (*ssopg.ProviderService, error) {
			return s.WithProviderDeletionSessionAcknowledgement(o.sessions.signing)
		},
		(*ssopg.ProviderService).WithProviderDeletionSessionConsumerApplication,
		func(s *ssopg.ProviderService) (*ssopg.ProviderService, error) {
			return s.WithProviderDeletionSessionCacheInvalidation(o.sessionCache.cache.native)
		},
		(*ssopg.ProviderService).WithProviderDeletionSessionCacheConsumerApplication,
		func(s *ssopg.ProviderService) (*ssopg.ProviderService, error) {
			return s.WithProviderDeletionAuditAcknowledgement(o.audit.config.Signing)
		},
		(*ssopg.ProviderService).WithProviderDeletionAuditConsumerApplication,
		(*ssopg.ProviderService).WithProviderDeletionOrganizationRetirement,
		func(s *ssopg.ProviderService) (*ssopg.ProviderService, error) {
			return s.WithProviderDeletionOrganizationConsumerApplication(o.organization.config.Signing)
		},
		func(s *ssopg.ProviderService) (*ssopg.ProviderService, error) {
			return s.WithProviderDeletionAuthorizationConsumerApplication(o.authorization.config.Signing)
		},
		func(s *ssopg.ProviderService) (*ssopg.ProviderService, error) {
			return s.WithProviderDeletionAuthorizationCacheApplication(o.authorizationCache.config.Signing)
		},
		func(s *ssopg.ProviderService) (*ssopg.ProviderService, error) {
			return s.WithProviderDeletionSCIMRetirement(o.scim.retirement)
		},
		func(s *ssopg.ProviderService) (*ssopg.ProviderService, error) {
			return s.WithProviderDeletionSCIMConsumerApplication(o.scim.config.Signing)
		},
		func(s *ssopg.ProviderService) (*ssopg.ProviderService, error) {
			return s.WithProviderDeletionSCIMOrganizationConsumerApplication(o.scimOrganization.retirement.config.Signing)
		},
		func(s *ssopg.ProviderService) (*ssopg.ProviderService, error) {
			return s.WithProviderDeletionSSOOIDCAcknowledgement(o.oidc.config.Signing)
		},
		(*ssopg.ProviderService).WithProviderDeletionSettlement,
	} {
		owner, err = option(owner)
		if err != nil {
			return out, err
		}
	}
	return owner.SettleProviderDeletion(bounded, r.ProviderID, r.CascadeID, r.Generation, expectedVersion, failed)
}
