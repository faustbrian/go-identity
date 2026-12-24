package reference

import (
	"context"
	"fmt"
	"slices"
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	organizationhttp "github.com/faustbrian/go-identity/http/organization"
	ssohttp "github.com/faustbrian/go-identity/http/sso"
	migrations "github.com/faustbrian/go-migrations/v3"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

const ssoProviderRegisterOAuthField = "reference_sso_provider_register_oauth"

// SSOProviderRegisterOAuthConfiguration selects native static OAuth2
// registration for one deployment-bound tenant and organization. The
// authorization owner provides the current org:sso-write decision. Selection
// does not opt into OIDC or enable provider sign-in.
type SSOProviderRegisterOAuthConfiguration struct {
	TenantID               identity.TenantID
	OrganizationID         string
	PolicyID, KeyReference string
	Authorization          ssopg.ProviderRegistrationAuthorization
	// Hooks optionally runs application hooks on this provider operation
	// (ssopg.ProviderServiceConfig.Hooks).
	Hooks *ssopg.ProviderHooks
}

func (c *SSOProviderRegisterOAuthConfiguration) registrationSelection() *SSOProviderRegisterOIDCConfiguration {
	if c == nil {
		return nil
	}
	return &SSOProviderRegisterOIDCConfiguration{
		TenantID: c.TenantID, OrganizationID: c.OrganizationID,
		PolicyID: c.PolicyID, KeyReference: c.KeyReference, Authorization: c.Authorization, Hooks: c.Hooks,
	}
}

// HTTPSSOProviderRegisterOAuthConfiguration independently exposes the keyed
// OAuth2 browser route. Leave quota fields empty to reuse a configured shared
// administrative limiter; transport selection requires the native owner.
type HTTPSSOProviderRegisterOAuthConfiguration HTTPSSOProviderRegisterOIDCConfiguration

func (HTTPSSOProviderRegisterOAuthConfiguration) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("reference.HTTPSSOProviderRegisterOAuthConfiguration(redacted)"))
}

func (HTTPSSOProviderRegisterOAuthConfiguration) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}

func (HTTPSSOProviderRegisterOAuthConfiguration) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}

func validateSSOProviderRegisterOAuthSelection(c StoreConfiguration) error {
	return validateSSOProviderRegistrationSelection(c, c.SSOProviderRegisterOAuth.registrationSelection(),
		(*HTTPSSOProviderRegisterOIDCConfiguration)(c.HTTPSSOProviderRegisterOAuth), ssoProviderRegisterOAuthField)
}

func composeSSOProviderRegisterOAuth(c StoreConfiguration, d ReferenceDependencies, crypto *envelope.Service, sessions *sessionState, org *organizationState, rate *httpRateState, candidates []*organizationhttp.AdminRateLimiter) (*ssoProviderRegisterOIDCState, error) {
	return composeSSOProviderRegistration(c, d, crypto, sessions, org, rate, candidates,
		c.SSOProviderRegisterOAuth.registrationSelection(), (*HTTPSSOProviderRegisterOIDCConfiguration)(c.HTTPSSOProviderRegisterOAuth), ssoProviderRegisterOAuthField)
}

func (s *ssoProviderRegisterOIDCState) RegisterOAuthProvider(ctx context.Context, b ssohttp.ProviderRegisterOIDCBrowser, r ssohttp.ProviderRegisterOAuthRequest) (sso.ProviderRegisterOauthResult, error) {
	browser, err := s.registrationBrowser(b)
	if err != nil {
		return sso.ProviderRegisterOauthResult{}, err
	}
	native, err := ssopg.NewProviderOAuthRegistrationBrowserService(s.pool, s.provider, browser)
	if err != nil {
		return sso.ProviderRegisterOauthResult{}, err
	}
	return native.ProviderRegisterOauth(ctx, ssopg.ProviderOAuthRegistrationBrowserRequest{
		AuthorizationEndpoint: r.AuthorizationEndpoint, TokenEndpoint: r.TokenEndpoint,
		IdentityEndpoint: r.IdentityEndpoint, RevocationEndpoint: r.RevocationEndpoint,
		IdentityProofPolicy: r.IdentityProofPolicy, Domains: r.Domains, Mapping: r.Mapping, Key: r.Key,
	})
}

func (s *Server) appendSSOProviderRegisterOAuthFeature(contributions []identityhttp.Feature, network identityhttp.NetworkConfig) ([]identityhttp.Feature, error) {
	f := s.state.features
	if f == nil || f.ssoProviderRegisterOAuth == nil || f.ssoProviderRegisterOAuth.admin == nil {
		return contributions, nil
	}
	native := f.ssoProviderRegisterOAuth
	feature, err := ssohttp.NewProviderRegisterOAuthFeature(ssohttp.ProviderRegisterOAuthConfig{
		Network: network, TrustedOrigins: native.origins, TrustedOrganizationID: native.scope.OrganizationID,
		Cookie: f.session.config.Cookie, Sessions: f.session.reader, Owner: native, AdminRate: native.admin,
		Now: time.Now, MaximumDuration: native.provider.MaximumDuration,
	})
	if err != nil {
		return nil, err
	}
	return s.appendSSOProviderRegistrationContribution(contributions, feature)
}

func (s StoreSet) ssoProviderRegisterOAuthMigrationCatalog(ctx context.Context, catalog []migrationHistory) ([]migrationHistory, error) {
	if s.state.features == nil || s.state.features.ssoProviderRegisterOAuth == nil {
		return catalog, nil
	}
	catalog, err := appendSSOProviderRegistrationMigrationHistory(ctx, catalog)
	if err != nil {
		return nil, err
	}
	return appendSSORegistrationOAuthProtocolHistory(ctx, catalog)
}

func appendSSORegistrationOAuthProtocolHistory(ctx context.Context, catalog []migrationHistory) ([]migrationHistory, error) {
	if slices.ContainsFunc(catalog, func(h migrationHistory) bool { return h.namespace == "identity_enterprise_oauth2" }) {
		return catalog, nil
	}
	// This is the existing static OAuth2 protocol prefix. It does not own
	// sign-in transaction or provider-token migrations.
	protocol := migrationHistory{namespace: "identity_enterprise_oauth2", owners: map[migrations.Version]ModuleID{}}
	if err := appendEnterpriseMigration(ctx, &protocol, "sso/postgres", ssopg.ProviderProtocolMigrationSource{Version: 1, ValidationVersion: 2},
		migrationGuard{version: 1, schema: "sso_providers", columns: []string{"providers.protocol"}, constraints: []string{"providers.sso_providers_protocol_check"}}); err != nil {
		return nil, err
	}
	return append(catalog, protocol), nil
}

var _ ssohttp.ProviderRegisterOAuthOwner = (*ssoProviderRegisterOIDCState)(nil)
var _ ssohttp.ProviderRegisterOAuthAdminRate = (*organizationhttp.AdminRateLimiter)(nil)
