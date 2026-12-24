package reference

import (
	"context"
	"fmt"
	"maps"
	"net/url"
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
	ssooidc "github.com/faustbrian/go-sso/oidc"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

// SSOProviderRegisterOIDCConfiguration selects registration for one
// trusted tenant and organization. The native authorization owner supplies
// the current registration decision, not a bypass for another lifecycle step.
type SSOProviderRegisterOIDCConfiguration struct {
	TenantID               identity.TenantID
	OrganizationID         string
	PolicyID, KeyReference string
	Authorization          ssopg.ProviderRegistrationAuthorization
	Discovery              *SSOProviderRegisterOIDCDiscoveryConfiguration
	// Hooks optionally runs application hooks on this provider operation
	// (ssopg.ProviderServiceConfig.Hooks).
	Hooks *ssopg.ProviderHooks
}

// SSOProviderRegisterOIDCDiscoveryConfiguration explicitly permits discovery
// registration using one exact deployment-approved issuer and source. Both
// values are configuration, never browser inputs. A nil Resolver selects
// Golib's public-HTTPS metadata fetcher. A trusted override must implement the
// same bounded resolution policy and remain available for the StoreSet's life.
type SSOProviderRegisterOIDCDiscoveryConfiguration struct {
	Issuer       string
	DiscoveryURL url.URL
	Resolver     ssopg.ProviderRegistrationMetadataResolver
	// Cache optionally reuses validated configuration for this exact approved
	// pairing. Nil preserves uncached resolution and native keyed retry behavior.
	Cache *SSOProviderRegisterOIDCDiscoveryCacheConfiguration
}

// SSOProviderRegisterOIDCDiscoveryCacheConfiguration selects one bounded metadata
// snapshot, not registration authority or native retry custody. TTL zero selects
// the catalog's one-hour default; explicit values must be five minutes..24 hours.
// Each StoreSet owns one cache; no background refresh or stale fallback occurs.
type SSOProviderRegisterOIDCDiscoveryCacheConfiguration struct {
	TTL time.Duration
}

func (c SSOProviderRegisterOIDCDiscoveryConfiguration) registrationResolver() (ssopg.ProviderRegistrationMetadataResolver, error) {
	canonical, err := ssooidc.NewRegistrationMetadataFetcher(c.Issuer, c.DiscoveryURL)
	if err != nil {
		return nil, err
	}
	resolver := c.Resolver
	if resolver == nil {
		resolver = canonical
	} else if nilServerDependency(resolver) {
		return nil, sso.ErrInvalidInput
	}
	if c.Cache != nil {
		return ssooidc.NewRegistrationMetadataCache(ssooidc.RegistrationMetadataCacheConfig{
			Issuer: c.Issuer, DiscoveryURL: c.DiscoveryURL, Resolver: resolver, TTL: c.Cache.TTL,
		})
	}
	return resolver, nil
}

// HTTPSSOProviderRegisterOIDCConfiguration separately exposes the browser
// route. Leave quota fields empty to reuse an already configured admin owner.
type HTTPSSOProviderRegisterOIDCConfiguration struct {
	Origins        []identityhttp.Origin
	AdminNamespace string
	AdminKey       [32]byte
	Denied         func(context.Context, organizationhttp.AdminRateEvent) error
}

func (HTTPSSOProviderRegisterOIDCConfiguration) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("reference.HTTPSSOProviderRegisterOIDCConfiguration(redacted)"))
}

func (HTTPSSOProviderRegisterOIDCConfiguration) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}

func (HTTPSSOProviderRegisterOIDCConfiguration) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}

type ssoProviderRegisterOIDCState struct {
	scope     SSOProviderRegisterOIDCConfiguration
	pool      *database.Pool
	provider  ssopg.ProviderServiceConfig
	csrf      []session.CSRFKey
	origins   []identityhttp.Origin
	admin     *organizationhttp.AdminRateLimiter
	ownsAdmin bool
}

func (s *ssoProviderRegisterOIDCState) close() {
	if s != nil && s.ownsAdmin {
		_ = s.admin.Close()
	}
}

func validateSSOProviderRegisterOIDCSelection(c StoreConfiguration) error {
	return validateSSOProviderRegistrationSelection(c, c.SSOProviderRegisterOIDC, c.HTTPSSOProviderRegisterOIDC, "reference_sso_provider_register_oidc")
}

func validateSSOProviderRegistrationSelection(c StoreConfiguration, native *SSOProviderRegisterOIDCConfiguration, browser *HTTPSSOProviderRegisterOIDCConfiguration, field string) error {
	invalid := identity.InvalidInputError{Field: field}
	if native == nil {
		if browser != nil {
			return invalid
		}
		return nil
	}
	if c.ProviderDiscovery != nil || c.OAuthWorkload != nil || c.Passkey != nil && c.Passkey.Standalone != nil ||
		c.Session == nil || c.OTP == nil || c.PasswordSignin == nil || c.Organization == nil ||
		c.PasswordSignin.Native.Transport != password.CookieSignin ||
		!validDirectorySelector(string(native.TenantID)) || !validDirectorySelector(native.OrganizationID) ||
		!validDirectorySelector(native.PolicyID) || !validDirectorySelector(native.KeyReference) || nilServerDependency(native.Authorization) {
		return invalid
	}
	if native.Discovery != nil {
		if _, err := native.Discovery.registrationResolver(); err != nil {
			return invalid
		}
	}
	if browser != nil && (c.HTTPRate == nil || len(browser.Origins) < 1 || len(browser.Origins) > 128) {
		return invalid
	}
	return nil
}

func composeSSOProviderRegisterOIDC(c StoreConfiguration, d ReferenceDependencies, crypto *envelope.Service, sessions *sessionState, org *organizationState, rate *httpRateState, candidates []*organizationhttp.AdminRateLimiter) (*ssoProviderRegisterOIDCState, error) {
	return composeSSOProviderRegistration(c, d, crypto, sessions, org, rate, candidates,
		c.SSOProviderRegisterOIDC, c.HTTPSSOProviderRegisterOIDC, "reference_sso_provider_register_oidc")
}

func composeSSOProviderRegistration(c StoreConfiguration, d ReferenceDependencies, crypto *envelope.Service, sessions *sessionState, org *organizationState, rate *httpRateState, candidates []*organizationhttp.AdminRateLimiter, selection *SSOProviderRegisterOIDCConfiguration, browser *HTTPSSOProviderRegisterOIDCConfiguration, field string) (*ssoProviderRegisterOIDCState, error) {
	if err := validateSSOProviderRegistrationSelection(c, selection, browser, field); err != nil {
		return nil, err
	}
	if selection == nil {
		return nil, nil
	}
	invalid := identity.InvalidInputError{Field: field}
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
	scope := *selection
	if scope.Discovery != nil {
		discovery := *scope.Discovery
		discovery.Resolver, err = discovery.registrationResolver()
		if err != nil {
			return nil, invalid
		}
		scope.Discovery = &discovery
	}
	native := &ssoProviderRegisterOIDCState{
		scope: scope, pool: d.PostgreSQL, csrf: slices.Clone(c.Session.CSRFKeys),
		provider: ssopg.ProviderServiceConfig{
			Clock: execution.Clock, MaximumDuration: min(5*time.Second, org.maximum, c.Session.Native.MaximumDuration),
			Sessions: sessions.reader, Session: execution.Repository, Profile: c.PasswordSignin.Native.Profile,
			LookupKeys: lookup, Organizations: org.repository, Authorization: execution.Authorization,
			PolicyID: scope.PolicyID, PolicyVersion: execution.PolicyVersion, Counters: counters,
			RequestKeys: c.OTP.RequestKeys, Coordinator: coordinator, Envelope: crypto, KeyReference: scope.KeyReference,
			Hooks: scope.Hooks,
		},
	}
	if browser == nil {
		return native, nil
	}
	if rate == nil {
		return nil, invalid
	}
	native.origins = slices.Clone(browser.Origins)
	native.admin, native.ownsAdmin, err = selectReferenceAdminRate(organizationhttp.AdminRateConfig{
		Shared: rate.backend, Namespace: browser.AdminNamespace, Key: browser.AdminKey, Denied: browser.Denied,
		Now: time.Now, MaximumDuration: c.HTTPRate.MaximumDuration,
	}, candidates)
	if err != nil {
		return nil, invalid
	}
	return native, nil
}

func (s *ssoProviderRegisterOIDCState) registrationBrowser(b ssohttp.ProviderRegisterOIDCBrowser) (ssopg.ProviderRegistrationBrowserConfig, error) {
	if b.TenantID != s.scope.TenantID || !b.Network.IsValid() {
		return ssopg.ProviderRegistrationBrowserConfig{}, sso.ErrForbidden
	}
	return ssopg.ProviderRegistrationBrowserConfig{
		TenantID: b.TenantID, Network: b.Network.String(), OrganizationID: s.scope.OrganizationID,
		Cookie: b.Cookie, CSRF: b.CSRF, CSRFKeys: s.csrf, Authority: s.scope.Authorization,
	}, nil
}

func (s *ssoProviderRegisterOIDCState) RegisterOIDCProvider(ctx context.Context, b ssohttp.ProviderRegisterOIDCBrowser, r ssohttp.ProviderRegisterOIDCRequest) (sso.ProviderRegisterOidcResult, error) {
	browser, err := s.registrationBrowser(b)
	if err != nil {
		return sso.ProviderRegisterOidcResult{}, err
	}
	native, err := ssopg.NewProviderRegistrationBrowserService(s.pool, s.provider, browser)
	if err != nil {
		return sso.ProviderRegisterOidcResult{}, err
	}
	return native.ProviderRegisterOidc(ctx, ssopg.ProviderRegistrationBrowserRequest{
		Issuer: r.Issuer, StaticMetadata: r.StaticMetadata, Domains: r.Domains, Mapping: r.Mapping, Key: r.Key,
	})
}

func (s *ssoProviderRegisterOIDCState) RegisterDiscoveredOIDCProvider(ctx context.Context, b ssohttp.ProviderRegisterOIDCBrowser, r ssohttp.ProviderRegisterOIDCDiscoveryRequest) (sso.ProviderRegisterOidcResult, error) {
	selected := s.scope.Discovery
	if selected == nil {
		return sso.ProviderRegisterOidcResult{}, sso.ErrForbidden
	}
	browser, err := s.registrationBrowser(b)
	if err != nil {
		return sso.ProviderRegisterOidcResult{}, err
	}
	native, err := ssopg.NewProviderRegistrationDiscoveredBrowserService(s.pool, s.provider, browser, selected.Resolver)
	if err != nil {
		return sso.ProviderRegisterOidcResult{}, err
	}
	return native.ProviderRegisterOidc(ctx, ssopg.ProviderRegistrationDiscoveredBrowserRequest{
		Issuer: selected.Issuer, DiscoveryURL: selected.DiscoveryURL, Domains: r.Domains, Mapping: r.Mapping, Key: r.Key,
	})
}

func (s *ssoProviderRegisterOIDCState) browserFeature(c ssohttp.ProviderRegisterOIDCConfig) (identityhttp.Feature, error) {
	if s.scope.Discovery != nil {
		return ssohttp.NewProviderRegisterOIDCFeatureWithDiscovery(c, s)
	}
	return ssohttp.NewProviderRegisterOIDCFeature(c)
}

func (s *Server) appendSSOProviderRegisterOIDCFeature(contributions []identityhttp.Feature, network identityhttp.NetworkConfig) ([]identityhttp.Feature, error) {
	f := s.state.features
	if f == nil || f.ssoProviderRegisterOIDC == nil || f.ssoProviderRegisterOIDC.admin == nil {
		return contributions, nil
	}
	native := f.ssoProviderRegisterOIDC
	feature, err := native.browserFeature(ssohttp.ProviderRegisterOIDCConfig{
		Network: network, TrustedOrigins: native.origins, TrustedOrganizationID: native.scope.OrganizationID,
		Cookie: f.session.config.Cookie, Sessions: f.session.reader, Owner: native, AdminRate: native.admin,
		Now: time.Now, MaximumDuration: native.provider.MaximumDuration,
	})
	if err != nil {
		return nil, err
	}
	return s.appendSSOProviderRegistrationContribution(contributions, feature)
}

func (s *Server) appendSSOProviderRegistrationContribution(contributions []identityhttp.Feature, feature identityhttp.Feature) ([]identityhttp.Feature, error) {
	guarded, err := s.guardEnterpriseFeatures([]identityhttp.Feature{feature})
	if err != nil {
		return nil, err
	}
	for i, sibling := range contributions {
		if sibling.ID() != feature.ID() {
			continue
		}
		combined, err := identityhttp.NewFeature(identityhttp.FeatureConfig{ID: sibling.ID(), Operations: append(sibling.Operations(), guarded[0].Operations()...)})
		if err != nil {
			return nil, err
		}
		contributions[i] = combined
		return contributions, nil
	}
	return append(contributions, guarded[0]), nil
}

func (s StoreSet) ssoProviderRegisterOIDCMigrationCatalog(ctx context.Context, catalog []migrationHistory) ([]migrationHistory, error) {
	if s.state.features == nil || s.state.features.ssoProviderRegisterOIDC == nil {
		return catalog, nil
	}
	return appendSSOProviderRegistrationMigrationHistory(ctx, catalog)
}

func appendSSOProviderRegistrationMigrationHistory(ctx context.Context, catalog []migrationHistory) ([]migrationHistory, error) {
	catalog, err := organizationCredentialAuthorityMigrationCatalog(ctx, catalog)
	if err != nil {
		return nil, err
	}
	if slices.ContainsFunc(catalog, func(h migrationHistory) bool { return h.namespace == "identity_enterprise_oidc" }) {
		return catalog, nil
	}
	// Reuse the installed static provider history without selecting a protocol
	// extension, login transaction, or separate domain-verification feature.
	providers, err := enterpriseProviderMigrationHistory(ctx, false, false)
	if err != nil {
		return nil, err
	}
	return append(catalog, providers), nil
}

var _ ssohttp.ProviderRegisterOIDCOwner = (*ssoProviderRegisterOIDCState)(nil)
var _ ssohttp.ProviderRegisterOIDCDiscoveryOwner = (*ssoProviderRegisterOIDCState)(nil)
var _ ssohttp.ProviderRegisterOIDCAdminRate = (*organizationhttp.AdminRateLimiter)(nil)
