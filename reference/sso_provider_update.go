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

// SSOProviderUpdateConfiguration binds updates to one trusted tenant and
// organization. Authorization is a borrowed current native policy owner: it
// must observe the real actor epoch and earliest decision deadline, not invent
// evidence from an unversioned authorization decision. All dependencies must
// outlive the graph and support concurrent bounded calls. This selection adds
// no registration, enablement, credentials, discovery or SAML operation.
type SSOProviderUpdateConfiguration struct {
	TenantID               identity.TenantID
	OrganizationID         string
	PolicyID, KeyReference string
	Authorization          ssopg.ProviderUpdateAuthorization
	// SAMLTrustedOrigin, when set, also selects the static SAML update profile
	// for providers registered under this exact SP origin. Only the IdP
	// HTTP-Redirect endpoint and mapping change; saml.ValidateRegistration
	// revalidates the successor. Empty keeps the OIDC/OAuth2-only route.
	SAMLTrustedOrigin identityhttp.Origin
	// Hooks optionally runs application hooks on this provider operation
	// (ssopg.ProviderServiceConfig.Hooks).
	Hooks *ssopg.ProviderHooks
}

// HTTPSSOProviderUpdateConfiguration independently opts into the exact keyed
// browser update route. Leave quota fields empty to borrow a co-selected exact
// AdminRateLimiter; otherwise supply its shared-backend deployment namespace,
// key and mandatory bounded denial callback. Organization HTTP and directory
// synchronization are not required. Origins must be exact trusted HTTPS origins.
type HTTPSSOProviderUpdateConfiguration struct {
	Origins        []identityhttp.Origin
	AdminNamespace string
	AdminKey       [32]byte
	Denied         func(context.Context, organizationhttp.AdminRateEvent) error
}

func (HTTPSSOProviderUpdateConfiguration) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("reference.HTTPSSOProviderUpdateConfiguration(redacted)"))
}
func (HTTPSSOProviderUpdateConfiguration) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (HTTPSSOProviderUpdateConfiguration) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}

type ssoProviderUpdateState struct {
	scope     SSOProviderUpdateConfiguration
	pool      *database.Pool
	provider  ssopg.ProviderServiceConfig
	csrf      []session.CSRFKey
	origins   []identityhttp.Origin
	admin     *organizationhttp.AdminRateLimiter
	ownsAdmin bool
}

func (s *ssoProviderUpdateState) close() {
	if s != nil && s.ownsAdmin {
		_ = s.admin.Close()
	}
}

func validateSSOProviderUpdateSelection(c StoreConfiguration) error {
	n, h := c.SSOProviderUpdate, c.HTTPSSOProviderUpdate
	invalid := identity.InvalidInputError{Field: "reference_sso_provider_update"}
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
		!validDirectorySelector(n.PolicyID) || !validDirectorySelector(n.KeyReference) || nilServerDependency(n.Authorization) ||
		n.SAMLTrustedOrigin != "" && !validReferenceSAMLProviderOrigin(n.SAMLTrustedOrigin) {
		return invalid
	}
	if h != nil && (c.HTTPRate == nil || len(h.Origins) == 0 || len(h.Origins) > 128) {
		return invalid
	}
	return nil
}

func composeSSOProviderUpdate(c StoreConfiguration, d ReferenceDependencies, crypto *envelope.Service, sessions *sessionState, org *organizationState, rate *httpRateState, candidates []*organizationhttp.AdminRateLimiter) (*ssoProviderUpdateState, error) {
	if c.SSOProviderUpdate == nil {
		return nil, nil
	}
	invalid := identity.InvalidInputError{Field: "reference_sso_provider_update"}
	if err := validateSSOProviderUpdateSelection(c); err != nil {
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
	// Per-request browser services retain the original coordinator's key history;
	// caller configuration edits must not change previously keyed intent custody.
	coordinator.RetainedFingerprintKeys = maps.Clone(coordinator.RetainedFingerprintKeys)
	if coordinator.FinalAuthentication != nil {
		final := *coordinator.FinalAuthentication
		coordinator.FinalAuthentication = &final
	}
	coordinator.QueryPolicy, coordinator.AdmissionPolicy = &query, &query
	scope := *c.SSOProviderUpdate
	native := &ssoProviderUpdateState{scope: scope, pool: d.PostgreSQL, csrf: slices.Clone(c.Session.CSRFKeys), provider: ssopg.ProviderServiceConfig{
		Clock: execution.Clock, MaximumDuration: min(5*time.Second, org.maximum, c.Session.Native.MaximumDuration),
		Sessions: sessions.reader, Session: execution.Repository, Profile: c.PasswordSignin.Native.Profile,
		LookupKeys: lookup, Organizations: org.repository, Authorization: execution.Authorization,
		PolicyID: scope.PolicyID, PolicyVersion: execution.PolicyVersion, Counters: counters,
		RequestKeys: c.OTP.RequestKeys, Coordinator: coordinator, Envelope: crypto, KeyReference: scope.KeyReference,
		Hooks: scope.Hooks,
	}}
	h := c.HTTPSSOProviderUpdate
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

func (s *ssoProviderUpdateState) UpdateProvider(ctx context.Context, b ssohttp.ProviderUpdateBrowser, r ssohttp.ProviderUpdateRequest) (sso.ProviderUpdateResult, error) {
	if b.TenantID != s.scope.TenantID || !b.Network.IsValid() {
		return sso.ProviderUpdateResult{}, sso.ErrForbidden
	}
	native, err := ssopg.NewProviderUpdateBrowserService(s.pool, s.provider, ssopg.ProviderUpdateBrowserConfig{
		TenantID: b.TenantID, Network: b.Network.String(), OrganizationID: s.scope.OrganizationID,
		Cookie: b.Cookie, CSRF: b.CSRF, CSRFKeys: s.csrf, Authority: s.scope.Authorization,
	})
	if err != nil {
		return sso.ProviderUpdateResult{}, err
	}
	if s.scope.SAMLTrustedOrigin != "" {
		native, err = native.WithSAMLRegistration(string(s.scope.SAMLTrustedOrigin), saml.ValidateRegistration)
		if err != nil {
			return sso.ProviderUpdateResult{}, err
		}
	}
	return native.ProviderUpdate(ctx, ssopg.ProviderUpdateBrowserRequest{ProviderID: r.ProviderID, ExpectedVersion: r.ExpectedVersion,
		Configuration: r.Configuration, Mapping: r.Mapping, Key: r.Key})
}

func (s *Server) appendSSOProviderUpdateFeature(contributions []identityhttp.Feature, network identityhttp.NetworkConfig) ([]identityhttp.Feature, error) {
	f := s.state.features
	if f == nil || f.ssoProviderUpdate == nil || f.ssoProviderUpdate.admin == nil {
		return contributions, nil
	}
	native := f.ssoProviderUpdate
	feature, err := ssohttp.NewProviderUpdateFeature(ssohttp.ProviderUpdateConfig{Network: network, TrustedOrigins: native.origins,
		Cookie: f.session.config.Cookie, Sessions: f.session.reader, Owner: native, AdminRate: native.admin,
		Now: time.Now, MaximumDuration: native.provider.MaximumDuration, SAML: native.scope.SAMLTrustedOrigin != ""})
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

var _ ssohttp.ProviderUpdateOwner = (*ssoProviderUpdateState)(nil)
var _ ssohttp.ProviderUpdateAdminRate = (*organizationhttp.AdminRateLimiter)(nil)
