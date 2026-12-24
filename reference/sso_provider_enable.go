package reference

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	organizationhttp "github.com/faustbrian/go-identity/http/organization"
	ssohttp "github.com/faustbrian/go-identity/http/sso"
	"github.com/faustbrian/go-identity/password"
	riskpg "github.com/faustbrian/go-identity/risk/postgres"
	"github.com/faustbrian/go-identity/session"
	database "github.com/faustbrian/go-postgres"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
	"github.com/faustbrian/go-sso/saml"
)

// SSOProviderEnableConfiguration selects static OIDC, OAuth2 or SAML enablement for one
// configured tenant and organization. The borrowed native authorization owner
// must supply current org:sso-write authority with its epoch and deadline.
// Native readiness and original request custody cannot be supplied by HTTP.
type SSOProviderEnableConfiguration struct {
	TenantID       identity.TenantID
	OrganizationID string
	// Protocol is "oidc", "oauth2" or "saml"; empty preserves OIDC. OAuth2 and
	// SAML require DisableAuthorization. OIDC must leave it unselected.
	Protocol               string
	PolicyID, KeyReference string
	Authorization          ssopg.ProviderEnableAuthorization
	DisableAuthorization   ssopg.ProviderDisableAuthorization
	// TrustedOrigin is the deployment's fixed SP origin for SAML only. Browser
	// origins are configured separately and cannot select the SP identity.
	TrustedOrigin identityhttp.Origin
	// Hooks optionally runs application hooks on this provider operation
	// (ssopg.ProviderServiceConfig.Hooks).
	Hooks *ssopg.ProviderHooks
}

// HTTPSSOProviderEnableConfiguration separately opts into the original-cookie
// and CSRF route. Leave quota fields empty to reuse a selected shared admin
// limiter, or configure its bounded shared-backend options.
type HTTPSSOProviderEnableConfiguration struct {
	Origins        []identityhttp.Origin
	AdminNamespace string
	AdminKey       [32]byte
	Denied         func(context.Context, organizationhttp.AdminRateEvent) error
}

func (HTTPSSOProviderEnableConfiguration) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("reference.HTTPSSOProviderEnableConfiguration(redacted)"))
}

func (HTTPSSOProviderEnableConfiguration) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}

func (HTTPSSOProviderEnableConfiguration) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}

type ssoProviderEnableState struct {
	scope     SSOProviderEnableConfiguration
	pool      *database.Pool
	provider  ssopg.ProviderServiceConfig
	csrf      []session.CSRFKey
	origins   []identityhttp.Origin
	admin     *organizationhttp.AdminRateLimiter
	ownsAdmin bool
}

func (s *ssoProviderEnableState) close() {
	if s != nil && s.ownsAdmin {
		_ = s.admin.Close()
	}
}

func validateSSOProviderEnableSelection(c StoreConfiguration) error {
	n, h := c.SSOProviderEnable, c.HTTPSSOProviderEnable
	invalid := identity.InvalidInputError{Field: "reference_sso_provider_enable"}
	if n == nil {
		if h != nil {
			return invalid
		}
		return nil
	}
	if c.ProviderDiscovery != nil || c.OAuthWorkload != nil || c.Passkey != nil && c.Passkey.Standalone != nil ||
		c.Session == nil || c.OTP == nil || c.PasswordSignin == nil || c.Organization == nil ||
		c.PasswordSignin.Native.Transport != password.CookieSignin ||
		!validDirectorySelector(string(n.TenantID)) || !validDirectorySelector(n.OrganizationID) ||
		!validDirectorySelector(n.PolicyID) || !validDirectorySelector(n.KeyReference) || nilServerDependency(n.Authorization) {
		return invalid
	}
	switch n.Protocol {
	case "", "oidc":
		if n.DisableAuthorization != nil || n.TrustedOrigin != "" {
			return invalid
		}
	case "oauth2":
		if nilServerDependency(n.DisableAuthorization) || n.TrustedOrigin != "" {
			return invalid
		}
	case "saml":
		if nilServerDependency(n.DisableAuthorization) || !validReferenceSAMLProviderOrigin(n.TrustedOrigin) {
			return invalid
		}
	default:
		return invalid
	}
	if h != nil && (c.HTTPRate == nil || len(h.Origins) < 1 || len(h.Origins) > 128) {
		return invalid
	}
	return nil
}

func composeSSOProviderEnable(c StoreConfiguration, d ReferenceDependencies, crypto *envelope.Service, sessions *sessionState, org *organizationState, rate *httpRateState, candidates []*organizationhttp.AdminRateLimiter) (*ssoProviderEnableState, error) {
	if err := validateSSOProviderEnableSelection(c); err != nil {
		return nil, err
	}
	if c.SSOProviderEnable == nil {
		return nil, nil
	}
	invalid := identity.InvalidInputError{Field: "reference_sso_provider_enable"}
	if d.PostgreSQL == nil || crypto == nil || sessions == nil || sessions.cookie == nil || org == nil || len(c.Session.CSRFKeys) < 1 || len(c.Session.CSRFKeys) > 4 {
		return nil, invalid
	}
	lookup := make(map[uint32]session.DigestKey, len(c.Session.Native.Validation.LookupKeys))
	probe, _ := session.ParseToken("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
	for _, key := range c.Session.Native.Validation.LookupKeys {
		digest, err := probe.Digest(key, "validation")
		if _, exists := lookup[digest.KeyVersion]; err != nil || exists {
			return nil, invalid
		}
		lookup[digest.KeyVersion] = key
	}
	counters, err := riskpg.NewRepository(c.Organization.Counters)
	if err != nil {
		return nil, invalid
	}
	execution := c.Session.Native.Execution
	coordinator, query := c.OTP.Coordinator, c.OTP.RequestKeys.Policy
	coordinator.RetainedFingerprintKeys = maps.Clone(coordinator.RetainedFingerprintKeys)
	if coordinator.FinalAuthentication != nil {
		final := *coordinator.FinalAuthentication
		coordinator.FinalAuthentication = &final
	}
	coordinator.QueryPolicy, coordinator.AdmissionPolicy = &query, &query
	scope := *c.SSOProviderEnable
	if scope.Protocol == "" {
		scope.Protocol = "oidc"
	}
	native := &ssoProviderEnableState{
		scope: scope, pool: d.PostgreSQL, csrf: slices.Clone(c.Session.CSRFKeys),
		provider: ssopg.ProviderServiceConfig{
			Clock: execution.Clock, MaximumDuration: min(5*time.Second, org.maximum, c.Session.Native.MaximumDuration),
			Sessions: sessions.reader, Session: execution.Repository, Profile: c.PasswordSignin.Native.Profile,
			LookupKeys: lookup, Organizations: org.repository, Authorization: execution.Authorization,
			PolicyID: c.SSOProviderEnable.PolicyID, PolicyVersion: execution.PolicyVersion, Counters: counters,
			RequestKeys: c.OTP.RequestKeys, Coordinator: coordinator, Envelope: crypto, KeyReference: c.SSOProviderEnable.KeyReference,
			Hooks: scope.Hooks,
		},
	}
	h := c.HTTPSSOProviderEnable
	if h == nil {
		return native, nil
	}
	if rate == nil {
		return nil, invalid
	}
	native.origins = slices.Clone(h.Origins)
	native.admin, native.ownsAdmin, err = selectReferenceAdminRate(organizationhttp.AdminRateConfig{
		Shared: rate.backend, Namespace: h.AdminNamespace, Key: h.AdminKey, Denied: h.Denied,
		Now: time.Now, MaximumDuration: c.HTTPRate.MaximumDuration,
	}, candidates)
	if err != nil {
		return nil, invalid
	}
	return native, nil
}

func (s *ssoProviderEnableState) EnableProvider(ctx context.Context, b ssohttp.ProviderEnableBrowser, r ssohttp.ProviderEnableRequest) (sso.ProviderEnableResult, error) {
	if b.TenantID != s.scope.TenantID || !b.Network.IsValid() {
		return sso.ProviderEnableResult{}, sso.ErrForbidden
	}
	browser := ssopg.ProviderEnableBrowserConfig{
		TenantID: b.TenantID, Network: b.Network.String(), OrganizationID: s.scope.OrganizationID,
		Cookie: b.Cookie, CSRF: b.CSRF, CSRFKeys: s.csrf, Authority: s.scope.Authorization,
	}
	request := ssopg.ProviderEnableBrowserRequest{
		ProviderID: r.ProviderID, ExpectedVersion: r.ExpectedVersion, Domain: r.Domain, Key: r.Key,
	}
	var native *ssopg.ProviderEnableBrowserService
	var err error
	switch s.scope.Protocol {
	case "oidc":
		native, err = ssopg.NewProviderEnableBrowserService(s.pool, s.provider, browser)
	case "oauth2":
		native, err = ssopg.NewProviderEnableOAuth2BrowserService(s.pool, s.provider, ssopg.ProviderEnableOAuth2BrowserConfig{
			Browser: browser, DisableAuthority: s.scope.DisableAuthorization,
		})
	case "saml":
		native, err = ssopg.NewProviderEnableSAMLBrowserService(s.pool, s.provider, ssopg.ProviderEnableSAMLBrowserConfig{
			Browser: browser, DisableAuthority: s.scope.DisableAuthorization, TrustedOrigin: string(s.scope.TrustedOrigin),
			RegistrationValidator: saml.ValidateRegistration, SigningCredentialValidator: saml.ValidateSPSigningCredential,
		})
	default:
		return sso.ProviderEnableResult{}, sso.ErrForbidden
	}
	if err != nil {
		return sso.ProviderEnableResult{}, err
	}
	return native.ProviderEnable(ctx, request)
}

func (s *Server) appendSSOProviderEnableFeature(contributions []identityhttp.Feature, network identityhttp.NetworkConfig) ([]identityhttp.Feature, error) {
	f := s.state.features
	if f == nil || f.ssoProviderEnable == nil || f.ssoProviderEnable.admin == nil {
		return contributions, nil
	}
	native := f.ssoProviderEnable
	feature, err := ssohttp.NewProviderEnableFeature(ssohttp.ProviderEnableConfig{
		Network: network, TrustedOrigins: native.origins, TrustedOrganizationID: native.scope.OrganizationID, TrustedProtocol: native.scope.Protocol,
		Cookie: f.session.config.Cookie, Sessions: f.session.reader, Owner: native, AdminRate: native.admin,
		Now: time.Now, MaximumDuration: native.provider.MaximumDuration,
	})
	if err != nil {
		return nil, err
	}
	guarded, err := s.guardEnterpriseFeatures([]identityhttp.Feature{feature})
	if err != nil {
		return nil, err
	}
	for i, sibling := range contributions {
		if sibling.ID() == feature.ID() {
			combined, err := identityhttp.NewFeature(identityhttp.FeatureConfig{ID: sibling.ID(), Operations: append(sibling.Operations(), guarded[0].Operations()...)})
			if err != nil {
				return nil, err
			}
			contributions[i] = combined
			return contributions, nil
		}
	}
	return append(contributions, guarded[0]), nil
}

var _ ssohttp.ProviderEnableOwner = (*ssoProviderEnableState)(nil)
var _ ssohttp.ProviderEnableAdminRate = (*organizationhttp.AdminRateLimiter)(nil)
