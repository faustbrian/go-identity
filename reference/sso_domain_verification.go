package reference

import (
	"bytes"
	"context"
	"fmt"
	"maps"
	"slices"
	"time"

	capabilitypg "github.com/faustbrian/go-capability/postgres/identity"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	organizationhttp "github.com/faustbrian/go-identity/http/organization"
	ssohttp "github.com/faustbrian/go-identity/http/sso"
	"github.com/faustbrian/go-identity/password"
	riskpg "github.com/faustbrian/go-identity/risk/postgres"
	"github.com/faustbrian/go-identity/session"
	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	database "github.com/faustbrian/go-postgres"
	ratelimit "github.com/faustbrian/go-rate-limit/v2"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/faustbrian/go-sso"
	domainverification "github.com/faustbrian/go-sso/domain-verification"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

// SSODomainVerificationConfiguration selects one installed disabled OIDC
// provider and existing Organization claim domain for the initial DNS profile.
// ProviderID is the actual registration result, not a synthetic rate identity.
// Engine is the concrete bounded DNS implementation, not an application proof
// callback. ObservationPolicy uses this graph's shared rate backend and must
// fail closed. Native one-use issuance/proof, keys and authorization remain
// their existing owners; dependencies must outlive the graph and recovery.
type SSODomainVerificationConfiguration struct {
	TenantID                   identity.TenantID
	OrganizationID, ProviderID string
	PolicyID, KeyReference     string
	Authorization              ssopg.DomainChallengeAuthorization
	Issuer                     capabilitypg.IssuerConfig
	Preparation                capabilitypg.IssuancePreparationConfig
	Engine                     *domainverification.Engine
	// HTTPSEngine optionally admits the HTTPS well-known proof method, using
	// the concrete bounded HTTPS fetcher (no redirect, status 200 only).
	HTTPSEngine       *domainverification.Engine
	ObservationPolicy ratelimit.Policy
	ObservationKey    [32]byte
	ChallengeTTL      time.Duration

	// ObservationCounters optionally retains redacted engine result telemetry.
	// The deployment owns this zero-value-ready, concurrent-safe counter set.
	ObservationCounters *sso.DomainObservationCounters
}

// HTTPSSODomainVerificationConfiguration separately selects the exact canonical
// challenge and keyed verify routes. Challenge shares rate.admin; verification
// uses the graph's rate.provider for the actual configured provider. Origin and
// original cookie/synchronizer are mandatory. Empty quota fields borrow a
// compatible co-selected admin owner; otherwise provide shared quota custody.
type HTTPSSODomainVerificationConfiguration struct {
	Origins        []identityhttp.Origin
	AdminNamespace string
	AdminKey       [32]byte
	Denied         func(context.Context, organizationhttp.AdminRateEvent) error
}

func (SSODomainVerificationConfiguration) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("reference.SSODomainVerificationConfiguration(redacted)"))
}
func (SSODomainVerificationConfiguration) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (SSODomainVerificationConfiguration) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (HTTPSSODomainVerificationConfiguration) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("reference.HTTPSSODomainVerificationConfiguration(redacted)"))
}
func (HTTPSSODomainVerificationConfiguration) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (HTTPSSODomainVerificationConfiguration) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}

type ssoDomainVerificationState struct {
	scope         SSODomainVerificationConfiguration
	pool          *database.Pool
	provider      ssopg.ProviderServiceConfig
	organizations *organizationpg.OperationService
	csrf          []session.CSRFKey
	observation   sso.DomainObservationRateConfig
	origins       []identityhttp.Origin
	admin         *organizationhttp.AdminRateLimiter
	ownsAdmin     bool
	providerRate  *identityhttp.AuthRateLimiter
}

func (s *ssoDomainVerificationState) close() {
	if s != nil && s.ownsAdmin {
		_ = s.admin.Close()
	}
}

func validateSSODomainVerificationSelection(c StoreConfiguration) error {
	n, h := c.SSODomainVerification, c.HTTPSSODomainVerification
	invalid := identity.InvalidInputError{Field: "reference_sso_domain_verification"}
	if n == nil {
		if h != nil {
			return invalid
		}
		return nil
	}
	if c.ProviderDiscovery != nil || c.OAuthWorkload != nil || c.Passkey != nil && c.Passkey.Standalone != nil || c.Session == nil || c.OTP == nil || c.PasswordSignin == nil || c.Organization == nil || c.HTTPRate == nil || c.PasswordSignin.Native.Transport != password.CookieSignin || c.Organization.Core.Domains.Version != 1 || c.Organization.Core.Domains.MaximumClaims == 0 || c.Organization.Core.Domains.EvidenceMaximumAge == 0 || !validDirectorySelector(string(n.TenantID)) || !validDirectorySelector(n.OrganizationID) || !validDirectorySelector(n.ProviderID) || !validDirectorySelector(n.PolicyID) || !validDirectorySelector(n.KeyReference) || nilServerDependency(n.Authorization) || n.Engine == nil || n.ObservationKey == ([32]byte{}) || n.ObservationPolicy.ID() == "" || n.ObservationPolicy.FailureMode() != ratelimit.FailClosed || n.ObservationPolicy.Algorithm() == ratelimit.Concurrency || n.ChallengeTTL < 15*time.Minute || n.ChallengeTTL > 24*time.Hour || n.ChallengeTTL%time.Second != 0 {
		return invalid
	}
	if h != nil && (len(h.Origins) == 0 || len(h.Origins) > 128) {
		return invalid
	}
	return nil
}

func composeSSODomainVerification(c StoreConfiguration, d ReferenceDependencies, crypto *envelope.Service, sessions *sessionState, org *organizationState, rate *httpRateState, candidates []*organizationhttp.AdminRateLimiter) (*ssoDomainVerificationState, error) {
	if err := validateSSODomainVerificationSelection(c); err != nil {
		return nil, err
	}
	if c.SSODomainVerification == nil {
		return nil, nil
	}
	invalid := identity.InvalidInputError{Field: "reference_sso_domain_verification"}
	if d.PostgreSQL == nil || crypto == nil || sessions == nil || sessions.cookie == nil || org == nil || org.operations == nil || rate == nil || len(c.Session.CSRFKeys) < 1 || len(c.Session.CSRFKeys) > 4 {
		return nil, invalid
	}
	scope := *c.SSODomainVerification
	// Copy retained native crypto policy once; a caller changing a key map must
	// not change the original issuance/recovery semantics of this live graph.
	scope.Issuer.RetainedReplayKeys = maps.Clone(scope.Issuer.RetainedReplayKeys)
	scope.Preparation.EnvelopeKeys = make(map[string][]byte, len(c.SSODomainVerification.Preparation.EnvelopeKeys))
	for id, key := range c.SSODomainVerification.Preparation.EnvelopeKeys {
		scope.Preparation.EnvelopeKeys[id] = bytes.Clone(key)
	}
	scope.Preparation.VerificationKeys = slices.Clone(scope.Preparation.VerificationKeys)
	for i := range scope.Preparation.VerificationKeys {
		scope.Preparation.VerificationKeys[i].HMAC = bytes.Clone(scope.Preparation.VerificationKeys[i].HMAC)
		scope.Preparation.VerificationKeys[i].Ed25519 = bytes.Clone(scope.Preparation.VerificationKeys[i].Ed25519)
	}
	issuer, err := capabilitypg.NewIssuer(scope.Issuer)
	if err != nil {
		return nil, invalid
	}
	if _, err := capabilitypg.NewIssuancePreparationCodec(issuer, scope.Preparation); err != nil {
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
	counterConfig := c.Organization.Counters
	if counterConfig.CommandCounters == nil {
		return nil, invalid
	}
	counterPolicy := *counterConfig.CommandCounters
	counterPolicy.Policy, err = counterPolicy.Policy.WithSSODomainChallenge()
	if err != nil {
		return nil, invalid
	}
	counterConfig.CommandCounters = &counterPolicy
	counters, err := riskpg.NewRepository(counterConfig)
	if err != nil {
		return nil, invalid
	}
	observations, err := ratelimit.NewService(rate.backend)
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
	native := &ssoDomainVerificationState{scope: scope, pool: d.PostgreSQL, organizations: org.operations, csrf: slices.Clone(c.Session.CSRFKeys), providerRate: rate.limiter, provider: ssopg.ProviderServiceConfig{Clock: execution.Clock, MaximumDuration: min(5*time.Second, org.maximum, c.Session.Native.MaximumDuration), Sessions: sessions.reader, Session: execution.Repository, Profile: c.PasswordSignin.Native.Profile, LookupKeys: lookup, Organizations: org.repository, Authorization: execution.Authorization, PolicyID: scope.PolicyID, PolicyVersion: execution.PolicyVersion, Counters: counters, RequestKeys: c.OTP.RequestKeys, Coordinator: coordinator, Envelope: crypto, KeyReference: scope.KeyReference}}
	native.observation = sso.DomainObservationRateConfig{Clock: execution.Clock, MaximumDuration: native.provider.MaximumDuration, Rate: observations, Policy: scope.ObservationPolicy, ObservationCounters: scope.ObservationCounters}
	if h := c.HTTPSSODomainVerification; h != nil {
		native.origins = slices.Clone(h.Origins)
		native.admin, native.ownsAdmin, err = selectReferenceAdminRate(organizationhttp.AdminRateConfig{Shared: rate.backend, Namespace: h.AdminNamespace, Key: h.AdminKey, Denied: h.Denied, Now: time.Now, MaximumDuration: c.HTTPRate.MaximumDuration}, candidates)
		if err != nil {
			return nil, invalid
		}
	}
	return native, nil
}

func (s *ssoDomainVerificationState) browser(ctx context.Context, b ssohttp.DomainBrowser) (*ssopg.DomainChallengeBrowserService, error) {
	if s == nil || b.TenantID != s.scope.TenantID || !b.Network.IsValid() {
		return nil, sso.ErrForbidden
	}
	config := ssopg.DomainChallengeBrowserConfig{TenantID: b.TenantID, OrganizationID: s.scope.OrganizationID, ProviderID: s.scope.ProviderID, Network: b.Network.String(), Cookie: b.Cookie, CSRF: b.CSRF, CSRFKeys: s.csrf, Authorization: s.scope.Authorization, Organizations: s.organizations, Issuer: s.scope.Issuer, Preparation: s.scope.Preparation, Engine: s.scope.Engine, Observation: s.observation, ObservationKey: s.scope.ObservationKey, ChallengeTTL: s.scope.ChallengeTTL}
	// A nil *Engine must stay a nil interface so HTTPS remains refused.
	if s.scope.HTTPSEngine != nil {
		config.HTTPSEngine = s.scope.HTTPSEngine
	}
	return ssopg.NewDomainChallengeBrowserService(ctx, s.pool, s.provider, config)
}

func (s *ssoDomainVerificationState) ChallengeDomain(ctx context.Context, b ssohttp.DomainBrowser, r sso.NativeDomainChallengeRequest) (sso.NativeDomainChallengeResult, error) {
	native, err := s.browser(ctx, b)
	if err != nil {
		return sso.NativeDomainChallengeResult{}, err
	}
	return native.ChallengeDomain(ctx, r)
}
func (s *ssoDomainVerificationState) VerifyDomain(ctx context.Context, b ssohttp.DomainBrowser, r sso.NativeDomainVerificationRequest) (organization.DomainEvidenceResult, error) {
	native, err := s.browser(ctx, b)
	if err != nil {
		return organization.DomainEvidenceResult{}, err
	}
	return native.VerifyDomain(ctx, r)
}

// SSODomainVerificationService uses this graph's initialized lifetime and exact
// tenant/provider selection. It owns no background work, journal or shutdown.
type SSODomainVerificationService struct{ state *storeState }

// SSODomains returns only the explicitly selected native initial DNS profile;
// it never mounts HTTP or grants current browser/organization authority.
func (f FeatureSet) SSODomains() (*SSODomainVerificationService, error) {
	if f.state == nil {
		return nil, identity.InvalidInputError{Field: "reference_sso_domain_verification"}
	}
	f.state.mu.Lock()
	defer f.state.mu.Unlock()
	if f.state.closed || f.state.features == nil || !f.state.features.composed || f.state.features.ssoDomainVerification == nil {
		return nil, identity.UnavailableError{}
	}
	return &SSODomainVerificationService{state: f.state}, nil
}
func (SSODomainVerificationService) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("reference.SSODomainVerificationService(redacted)"))
}
func (SSODomainVerificationService) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (SSODomainVerificationService) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}

func (s *SSODomainVerificationService) ChallengeDomain(ctx context.Context, b ssohttp.DomainBrowser, r sso.NativeDomainChallengeRequest) (sso.NativeDomainChallengeResult, error) {
	if s == nil || s.state == nil {
		return sso.NativeDomainChallengeResult{}, identity.InvalidInputError{Field: "reference_sso_domain_verification"}
	}
	bounded, done, err := (composedPasswordReset{state: s.state}).enter(ctx, b.TenantID)
	if err != nil {
		return sso.NativeDomainChallengeResult{}, err
	}
	defer done()
	native := s.state.features.ssoDomainVerification
	if native == nil {
		return sso.NativeDomainChallengeResult{}, identity.UnavailableError{}
	}
	return native.ChallengeDomain(bounded, b, r)
}
func (s *SSODomainVerificationService) VerifyDomain(ctx context.Context, b ssohttp.DomainBrowser, r sso.NativeDomainVerificationRequest) (organization.DomainEvidenceResult, error) {
	if s == nil || s.state == nil {
		return organization.DomainEvidenceResult{}, identity.InvalidInputError{Field: "reference_sso_domain_verification"}
	}
	bounded, done, err := (composedPasswordReset{state: s.state}).enter(ctx, b.TenantID)
	if err != nil {
		return organization.DomainEvidenceResult{}, err
	}
	defer done()
	native := s.state.features.ssoDomainVerification
	if native == nil {
		return organization.DomainEvidenceResult{}, identity.UnavailableError{}
	}
	return native.VerifyDomain(bounded, b, r)
}

func (s *Server) appendSSODomainVerificationFeature(contributions []identityhttp.Feature, network identityhttp.NetworkConfig) ([]identityhttp.Feature, error) {
	if s == nil || s.state == nil || s.state.features == nil || s.state.features.ssoDomainVerification == nil || s.state.features.ssoDomainVerification.admin == nil {
		return contributions, nil
	}
	f, native := s.state.features, s.state.features.ssoDomainVerification
	feature, err := ssohttp.NewDomainVerificationFeature(ssohttp.DomainVerificationConfig{Network: network, TrustedOrigins: native.origins, Cookie: f.session.config.Cookie, Sessions: f.session.reader, Owner: native, AdminRate: native.admin, ProviderRate: native.providerRate, ProviderID: native.scope.ProviderID, OrganizationID: native.scope.OrganizationID, Now: time.Now, MaximumDuration: native.provider.MaximumDuration})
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
