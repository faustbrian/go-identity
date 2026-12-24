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
)

// SSOProviderDisableConfiguration selects native static-provider disablement
// for one trusted tenant, organization and exact Protocol ("oidc", "oauth2" or "saml").
// The request cannot replace these selectors. Authorization must supply current
// native org:sso-write evidence, including the fenced actor epoch and exclusive
// deadline. Borrowed dependencies must outlive the graph and support concurrent,
// bounded calls. This adds no enablement, deletion or provider network I/O.
// SAML shutdown does not require a current signer or usable IdP.
type SSOProviderDisableConfiguration struct {
	TenantID               identity.TenantID
	OrganizationID         string
	Protocol               string
	PolicyID, KeyReference string
	Authorization          ssopg.ProviderDisableAuthorization
	// Hooks optionally runs application hooks on this provider operation
	// (ssopg.ProviderServiceConfig.Hooks).
	Hooks *ssopg.ProviderHooks
}

// HTTPSSOProviderDisableConfiguration independently selects the canonical
// original-cookie/CSRF disable route. Leave quota fields empty to borrow the
// co-selected exact AdminRateLimiter; otherwise supply its shared-backend
// namespace, key and bounded denial callback. Origins must be exact trusted
// HTTPS origins. The route accepts no caller command or Idempotency-Key.
type HTTPSSOProviderDisableConfiguration struct {
	Origins        []identityhttp.Origin
	AdminNamespace string
	AdminKey       [32]byte
	Denied         func(context.Context, organizationhttp.AdminRateEvent) error
}

func (HTTPSSOProviderDisableConfiguration) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("reference.HTTPSSOProviderDisableConfiguration(redacted)"))
}
func (HTTPSSOProviderDisableConfiguration) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (HTTPSSOProviderDisableConfiguration) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}

type ssoProviderDisableState struct {
	scope     SSOProviderDisableConfiguration
	pool      *database.Pool
	provider  ssopg.ProviderServiceConfig
	csrf      []session.CSRFKey
	origins   []identityhttp.Origin
	admin     *organizationhttp.AdminRateLimiter
	ownsAdmin bool
}

func (s *ssoProviderDisableState) close() {
	if s != nil && s.ownsAdmin {
		_ = s.admin.Close()
	}
}

func validateSSOProviderDisableSelection(c StoreConfiguration) error {
	n, h := c.SSOProviderDisable, c.HTTPSSOProviderDisable
	invalid := identity.InvalidInputError{Field: "reference_sso_provider_disable"}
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
	if n.Protocol != "oidc" && n.Protocol != "oauth2" && n.Protocol != "saml" {
		return invalid
	}
	if h != nil && (c.HTTPRate == nil || len(h.Origins) == 0 || len(h.Origins) > 128) {
		return invalid
	}
	return nil
}

func composeSSOProviderDisable(c StoreConfiguration, d ReferenceDependencies, crypto *envelope.Service, sessions *sessionState, org *organizationState, rate *httpRateState, candidates []*organizationhttp.AdminRateLimiter) (*ssoProviderDisableState, error) {
	if c.SSOProviderDisable == nil {
		return nil, nil
	}
	invalid := identity.InvalidInputError{Field: "reference_sso_provider_disable"}
	if err := validateSSOProviderDisableSelection(c); err != nil {
		return nil, err
	}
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
	// Like the native update owner, canonical disable recovery retains the
	// original prepared-request key history across later caller config edits.
	coordinator.RetainedFingerprintKeys = maps.Clone(coordinator.RetainedFingerprintKeys)
	if coordinator.FinalAuthentication != nil {
		final := *coordinator.FinalAuthentication
		coordinator.FinalAuthentication = &final
	}
	coordinator.QueryPolicy, coordinator.AdmissionPolicy = &query, &query
	scope := *c.SSOProviderDisable
	native := &ssoProviderDisableState{scope: scope, pool: d.PostgreSQL, csrf: slices.Clone(c.Session.CSRFKeys), provider: ssopg.ProviderServiceConfig{
		Clock: execution.Clock, MaximumDuration: min(5*time.Second, org.maximum, c.Session.Native.MaximumDuration),
		Sessions: sessions.reader, Session: execution.Repository, Profile: c.PasswordSignin.Native.Profile,
		LookupKeys: lookup, Organizations: org.repository, Authorization: execution.Authorization,
		PolicyID: scope.PolicyID, PolicyVersion: execution.PolicyVersion, Counters: counters,
		RequestKeys: c.OTP.RequestKeys, Coordinator: coordinator, Envelope: crypto, KeyReference: scope.KeyReference,
		Hooks: scope.Hooks,
	}}
	h := c.HTTPSSOProviderDisable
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

func (s *ssoProviderDisableState) DisableProvider(ctx context.Context, b ssohttp.ProviderDisableBrowser, r sso.ProviderDisableRequest) (sso.ProviderDisableResult, error) {
	if b.TenantID != s.scope.TenantID || !b.Network.IsValid() {
		return sso.ProviderDisableResult{}, sso.ErrForbidden
	}
	native, err := ssopg.NewProviderDisableBrowserService(s.pool, s.provider, ssopg.ProviderDisableBrowserConfig{
		TenantID: b.TenantID, Network: b.Network.String(), OrganizationID: s.scope.OrganizationID,
		Cookie: b.Cookie, CSRF: b.CSRF, CSRFKeys: s.csrf, Authority: s.scope.Authorization,
	})
	if err != nil {
		return sso.ProviderDisableResult{}, err
	}
	// The native methods bind different canonical identities; never infer or
	// retry another protocol when an exact native call fails.
	switch s.scope.Protocol {
	case "oidc":
		return native.ProviderDisable(ctx, r)
	case "oauth2":
		return native.ProviderDisableOAuth2(ctx, r)
	case "saml":
		return native.ProviderDisableSAML(ctx, r)
	default:
		return sso.ProviderDisableResult{}, sso.ErrInvalidInput
	}
}

func (s *Server) appendSSOProviderDisableFeature(contributions []identityhttp.Feature, network identityhttp.NetworkConfig) ([]identityhttp.Feature, error) {
	f := s.state.features
	if f == nil || f.ssoProviderDisable == nil || f.ssoProviderDisable.admin == nil {
		return contributions, nil
	}
	native := f.ssoProviderDisable
	feature, err := ssohttp.NewProviderDisableFeature(ssohttp.ProviderDisableConfig{Network: network, TrustedOrigins: native.origins,
		Cookie: f.session.config.Cookie, Sessions: f.session.reader, Owner: native, AdminRate: native.admin,
		Now: time.Now, MaximumDuration: native.provider.MaximumDuration})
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

var _ ssohttp.ProviderDisableOwner = (*ssoProviderDisableState)(nil)
var _ ssohttp.ProviderDisableAdminRate = (*organizationhttp.AdminRateLimiter)(nil)
