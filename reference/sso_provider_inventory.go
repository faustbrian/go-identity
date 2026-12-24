package reference

import (
	"context"
	"fmt"
	"maps"
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	ssohttp "github.com/faustbrian/go-identity/http/sso"
	"github.com/faustbrian/go-identity/password"
	riskpg "github.com/faustbrian/go-identity/risk/postgres"
	"github.com/faustbrian/go-identity/session"
	database "github.com/faustbrian/go-postgres"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

// SSOProviderInventoryConfiguration binds native provider reads to a trusted
// tenant and organization. The current session execution policy supplies native
// org:sso-read authority. Persisted enforcement governance must already exist;
// selection and reads neither initialize policy nor invent its revision.
type SSOProviderInventoryConfiguration struct {
	TenantID               identity.TenantID
	OrganizationID         string
	PolicyID, KeyReference string
}

// HTTPSSOProviderInventoryConfiguration independently opts into safe provider
// Get/List. Leave all quota fields empty to borrow a co-selected exact canonical
// safe limiter. Otherwise supply the native shared-backend namespace, bounded
// emergency capacity and mandatory synchronous degradation auditor.
type HTTPSSOProviderInventoryConfiguration struct {
	SafeNamespace        string
	EmergencyMaximumKeys int
	Degraded             func(context.Context, identityhttp.SafeRateEvent) error
}

func (HTTPSSOProviderInventoryConfiguration) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("reference.HTTPSSOProviderInventoryConfiguration(redacted)"))
}
func (HTTPSSOProviderInventoryConfiguration) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (HTTPSSOProviderInventoryConfiguration) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}

type ssoProviderInventoryState struct {
	scope    SSOProviderInventoryConfiguration
	pool     *database.Pool
	provider ssopg.ProviderServiceConfig
	safe     *identityhttp.SafeRateLimiter
	ownsSafe bool
}

func (s *ssoProviderInventoryState) close() {
	if s != nil && s.ownsSafe {
		_ = s.safe.Close()
	}
}

func validateSSOProviderInventorySelection(c StoreConfiguration) error {
	n, h := c.SSOProviderInventory, c.HTTPSSOProviderInventory
	invalid := identity.InvalidInputError{Field: "reference_sso_provider_inventory"}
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
		!validDirectorySelector(n.PolicyID) || !validDirectorySelector(n.KeyReference) {
		return invalid
	}
	if h != nil && c.HTTPRate == nil {
		return invalid
	}
	return nil
}

func composeSSOProviderInventory(c StoreConfiguration, d ReferenceDependencies, crypto *envelope.Service, sessions *sessionState, org *organizationState, rate *httpRateState, existing *identityhttp.SafeRateLimiter) (*ssoProviderInventoryState, error) {
	if c.SSOProviderInventory == nil {
		return nil, nil
	}
	invalid := identity.InvalidInputError{Field: "reference_sso_provider_inventory"}
	if err := validateSSOProviderInventorySelection(c); err != nil {
		return nil, err
	}
	if d.PostgreSQL == nil || crypto == nil || sessions == nil || sessions.cookie == nil || org == nil {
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
	// The native read facade borrows the actual provider-service dependencies;
	// it never admits a request key, opens a credential or initializes policy.
	coordinator.RetainedFingerprintKeys = maps.Clone(coordinator.RetainedFingerprintKeys)
	if coordinator.FinalAuthentication != nil {
		final := *coordinator.FinalAuthentication
		coordinator.FinalAuthentication = &final
	}
	coordinator.QueryPolicy, coordinator.AdmissionPolicy = &query, &query
	scope := *c.SSOProviderInventory
	native := &ssoProviderInventoryState{scope: scope, pool: d.PostgreSQL, provider: ssopg.ProviderServiceConfig{
		Clock: execution.Clock, MaximumDuration: min(5*time.Second, org.maximum, c.Session.Native.MaximumDuration),
		Sessions: sessions.reader, Session: execution.Repository, Profile: c.PasswordSignin.Native.Profile,
		LookupKeys: lookup, Organizations: org.repository, Authorization: execution.Authorization,
		PolicyID: scope.PolicyID, PolicyVersion: execution.PolicyVersion, Counters: counters,
		RequestKeys: c.OTP.RequestKeys, Coordinator: coordinator, Envelope: crypto, KeyReference: scope.KeyReference,
	}}
	h := c.HTTPSSOProviderInventory
	if h == nil {
		return native, nil
	}
	if rate == nil {
		return nil, invalid
	}
	if existing != nil {
		if !existing.Configured() || h.SafeNamespace != "" || h.EmergencyMaximumKeys != 0 || h.Degraded != nil {
			return nil, invalid
		}
		native.safe = existing
		return native, nil
	}
	native.safe, err = identityhttp.NewSafeRateLimiter(identityhttp.SafeRateConfig{
		Shared: rate.backend, Namespace: h.SafeNamespace, Now: time.Now, Degraded: h.Degraded,
		MaximumDuration: c.HTTPRate.MaximumDuration, EmergencyMaximumKeys: h.EmergencyMaximumKeys,
	})
	if err != nil {
		return nil, invalid
	}
	native.ownsSafe = true
	return native, nil
}

func ssoProviderInventoryExistingSafe(org *organizationHTTPState, directory *directorySyncState, sessions *sessionHTTPState, mfa *mfaListHTTPState, email *emailAddressesHTTPState, passkey *passkeyHTTPState, apiKey *apiKeyHTTPState, locales *localePreferencesHTTPState, scim *managedSCIMReadState) *identityhttp.SafeRateLimiter {
	// Match the existing organization/directory and ordinary-browser borrow
	// chains. Reusing an owner also retains its one emergency allocation.
	switch {
	case org != nil && org.safe != nil:
		return org.safe
	case directory != nil && directory.safe != nil:
		return directory.safe
	case sessions != nil && sessions.rate != nil:
		return sessions.rate
	case mfa != nil && mfa.rate != nil:
		return mfa.rate
	case email != nil && email.rate != nil:
		return email.rate
	case passkey != nil && passkey.safe != nil:
		return passkey.safe
	case apiKey != nil && apiKey.safe != nil:
		return apiKey.safe
	case locales != nil && locales.rate != nil:
		return locales.rate
	case scim != nil && scim.rate != nil:
		return scim.rate
	default:
		return nil
	}
}

func (s *ssoProviderInventoryState) browser(b ssohttp.ProviderInventoryBrowser) (*ssopg.ProviderBrowserReadService, error) {
	if b.TenantID != s.scope.TenantID || !b.Network.IsValid() {
		return nil, sso.ErrForbidden
	}
	return ssopg.NewProviderBrowserReadService(s.pool, s.provider, ssopg.ProviderBrowserReadConfig{
		TenantID: b.TenantID, Network: b.Network.String(), OrganizationID: s.scope.OrganizationID, Cookie: b.Cookie,
	})
}

func (s *ssoProviderInventoryState) GetProvider(ctx context.Context, b ssohttp.ProviderInventoryBrowser, id sso.ProviderID) (sso.ProviderGetResult, error) {
	native, err := s.browser(b)
	if err != nil {
		return sso.ProviderGetResult{}, err
	}
	return native.ProviderGet(ctx, id)
}

func (s *ssoProviderInventoryState) ListProviders(ctx context.Context, b ssohttp.ProviderInventoryBrowser, r ssohttp.ProviderInventoryListRequest) (sso.ProviderListResult, error) {
	if r.OrganizationID != s.scope.OrganizationID {
		return sso.ProviderListResult{}, sso.ErrForbidden
	}
	native, err := s.browser(b)
	if err != nil {
		return sso.ProviderListResult{}, err
	}
	return native.ProviderList(ctx, ssopg.ProviderBrowserReadListRequest{Cursor: r.Cursor, Limit: r.Limit})
}

func (s *Server) appendSSOProviderInventoryFeature(contributions []identityhttp.Feature, network identityhttp.NetworkConfig) ([]identityhttp.Feature, error) {
	f := s.state.features
	if f == nil || f.ssoProviderInventory == nil || f.ssoProviderInventory.safe == nil {
		return contributions, nil
	}
	native := f.ssoProviderInventory
	feature, err := ssohttp.NewProviderInventoryFeature(ssohttp.ProviderInventoryConfig{Network: network,
		Cookie: f.session.config.Cookie, Sessions: f.session.reader, Owner: native, SafeRate: native.safe,
		TrustedOrganizationID: native.scope.OrganizationID, Now: time.Now, MaximumDuration: native.provider.MaximumDuration})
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

var _ ssohttp.ProviderInventoryOwner = (*ssoProviderInventoryState)(nil)
