package reference

import (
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
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	organization "github.com/faustbrian/go-organization"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

// SSOEnforcementUpdateConfiguration selects native keyed enforcement updates
// for one trusted tenant and organization. The selected password/TOTP owner must
// use EnforcementSigninPolicy and admit no ungated alternative sign-in owner.
// Authorization and BreakGlassAuthorization supply separate current native
// decisions. RecoveryIssuer must select the dedicated identity.sso.break-glass
// audience and its own key custody; construction and updates issue no grant.
// MaximumTOTPAge is positive and at most five minutes. MaximumProviders bounds
// the provider rows the enforcement router reads per organization, disabled
// rows included; an organization with more rows cannot route. A provider
// routes only the one domain it was enabled for, so v1 updates for N domains
// need N enabled providers within this bound. Zero selects
// DefaultSSOEnforcementMaximumProviders; above 128 is refused. Borrowed dependencies
// must outlive the graph and support concurrent bounded calls. Existing native
// enforcement, provider, organization and request-preparation migrations must
// be installed; this selection neither initializes policy nor creates schemas.
type SSOEnforcementUpdateConfiguration struct {
	TenantID                identity.TenantID
	OrganizationID          string
	PolicyID, KeyReference  string
	Authorization           ssopg.EnforcementUpdateAuthorization
	BreakGlassAuthorization ssopg.BreakGlassIssueAuthorization
	RecoveryIssuer          capabilitypg.IssuerConfig
	ReasonCommitmentKey     [32]byte
	MaximumTOTPAge          time.Duration
	MaximumProviders        uint32
}

// DefaultSSOEnforcementMaximumProviders is the enforcement router's provider
// window when MaximumProviders is zero: the v1 VerifiedDomains bound, so a
// required policy can name every domain the operation admits.
const DefaultSSOEnforcementMaximumProviders uint32 = 128

// maximumProviders resolves the configured provider window.
func (c SSOEnforcementUpdateConfiguration) maximumProviders() uint32 {
	if c.MaximumProviders == 0 {
		return DefaultSSOEnforcementMaximumProviders
	}
	return c.MaximumProviders
}

func (SSOEnforcementUpdateConfiguration) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("reference.SSOEnforcementUpdateConfiguration(redacted)"))
}
func (SSOEnforcementUpdateConfiguration) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (SSOEnforcementUpdateConfiguration) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}

// HTTPSSOEnforcementUpdateConfiguration independently selects the canonical
// keyed original-cookie/CSRF route. Origins are exact trusted HTTPS origins.
// Leave quota fields empty to borrow the selected shared AdminRateLimiter;
// otherwise provide its shared-backend namespace, key and bounded denial owner.
// This exposes no recovery grant or emergency policy-change operation.
type HTTPSSOEnforcementUpdateConfiguration struct {
	Origins        []identityhttp.Origin
	AdminNamespace string
	AdminKey       [32]byte
	Denied         func(context.Context, organizationhttp.AdminRateEvent) error
}

func (HTTPSSOEnforcementUpdateConfiguration) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("reference.HTTPSSOEnforcementUpdateConfiguration(redacted)"))
}
func (HTTPSSOEnforcementUpdateConfiguration) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (HTTPSSOEnforcementUpdateConfiguration) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}

type ssoEnforcementUpdateState struct {
	scope     SSOEnforcementUpdateConfiguration
	service   *ssopg.EnforcementUpdateKeyedService
	maximum   time.Duration
	origins   []identityhttp.Origin
	admin     *organizationhttp.AdminRateLimiter
	ownsAdmin bool
}

func (s *ssoEnforcementUpdateState) close() {
	if s != nil && s.ownsAdmin {
		_ = s.admin.Close()
	}
}

func validateSSOEnforcementUpdateSelection(c StoreConfiguration) error {
	n, h := c.SSOEnforcementUpdate, c.HTTPSSOEnforcementUpdate
	invalid := identity.InvalidInputError{Field: "reference_sso_enforcement_update"}
	if n == nil {
		if h != nil {
			return invalid
		}
		return nil
	}
	if c.Session == nil || c.OTP == nil || c.PasswordSignin == nil ||
		!validDirectorySelector(string(n.TenantID)) || !validDirectorySelector(n.OrganizationID) ||
		!validDirectorySelector(n.PolicyID) || !validDirectorySelector(n.KeyReference) ||
		nilServerDependency(n.Authorization) || nilServerDependency(n.BreakGlassAuthorization) ||
		n.RecoveryIssuer.Audience != "identity.sso.break-glass" || n.ReasonCommitmentKey == ([32]byte{}) ||
		n.MaximumTOTPAge <= 0 || n.MaximumTOTPAge > 5*time.Minute || n.MaximumProviders > 128 {
		return invalid
	}
	policy, selected := referenceNativeRequiredSSOPolicy(c.PasswordSignin)
	if !selected || policy == nil {
		return invalid
	}
	if err := validateRequiredSSOSelection(c); err != nil {
		return err
	}
	if h != nil && (c.HTTPRate == nil || len(h.Origins) == 0 || len(h.Origins) > 128) {
		return invalid
	}
	return nil
}

func composeSSOEnforcementUpdate(c StoreConfiguration, d ReferenceDependencies, crypto *envelope.Service, sessions *sessionState, rate *httpRateState, candidates []*organizationhttp.AdminRateLimiter) (*ssoEnforcementUpdateState, error) {
	if err := validateSSOEnforcementUpdateSelection(c); err != nil {
		return nil, err
	}
	if c.SSOEnforcementUpdate == nil {
		return nil, nil
	}
	invalid := identity.InvalidInputError{Field: "reference_sso_enforcement_update"}
	if d.PostgreSQL == nil || crypto == nil || sessions == nil || sessions.cookie == nil {
		return nil, invalid
	}
	scope := *c.SSOEnforcementUpdate
	execution := c.Session.Native.Execution
	maximum := min(5*time.Second, c.Session.Native.MaximumDuration)
	validation := c.Session.Native.Validation
	validation.Clock = execution.Clock
	administration := ssopg.EnforcementAdminAdmissionConfig{
		Session:       sessionpg.SessionServiceConfig{Repository: execution.Repository, Profile: c.PasswordSignin.Native.Profile, Validation: validation},
		Authorization: scope.Authorization, PolicyVersion: execution.PolicyVersion,
		MaximumDuration: maximum, MaximumTOTPAge: scope.MaximumTOTPAge, CSRFKeys: slices.Clone(c.Session.CSRFKeys),
	}
	coordinator, query := c.OTP.Coordinator, c.OTP.RequestKeys.Policy
	if query.PolicyVersion != execution.PolicyVersion || !sameServerAuthorization(query.Authorization, execution.Authorization) {
		return nil, invalid
	}
	coordinator.RetainedFingerprintKeys = maps.Clone(coordinator.RetainedFingerprintKeys)
	coordinator.QueryPolicy = &query
	coordinator.AdmissionPolicy, coordinator.FinalAuthentication = nil, nil
	issuer, err := capabilitypg.NewIssuer(scope.RecoveryIssuer)
	if err != nil {
		return nil, invalid
	}
	recovery, err := ssopg.NewBreakGlassIssueService(d.PostgreSQL, ssopg.BreakGlassIssueConfig{
		Session: administration.Session, Authorization: scope.BreakGlassAuthorization,
		PolicyID: scope.PolicyID, PolicyVersion: execution.PolicyVersion, MaximumDuration: maximum,
		MaximumTOTPAge: scope.MaximumTOTPAge, CSRFKeys: administration.CSRFKeys, Coordinator: coordinator,
		Issuer: issuer, Envelope: crypto, KeyReference: scope.KeyReference, ReasonCommitmentKey: scope.ReasonCommitmentKey,
	})
	if err != nil {
		return nil, err
	}
	// The native activation request names one exact provider. The v1 update
	// routes every declared domain over the organization's provider window,
	// one enabled provider per domain; no deployment default is selected.
	router, err := ssopg.NewProviderRouter(d.PostgreSQL, ssopg.ProviderRouterConfig{
		Clock: execution.Clock, Envelope: crypto, MaximumDuration: maximum,
		Lifetime: maximum, PolicyVersion: execution.PolicyVersion, MaximumProviders: scope.maximumProviders(),
	})
	if err != nil {
		return nil, err
	}
	activation, err := ssopg.NewEnforcementActivationService(d.PostgreSQL, ssopg.EnforcementActivationConfig{
		Administration: administration, ProviderRouter: router, BreakGlassIssuer: recovery, PolicyID: scope.PolicyID, Coordinator: coordinator,
	})
	if err != nil {
		return nil, err
	}
	deactivation, err := ssopg.NewEnforcementDeactivationService(d.PostgreSQL, ssopg.EnforcementDeactivationConfig{
		Administration: administration, PolicyID: scope.PolicyID, Coordinator: coordinator,
	})
	if err != nil {
		return nil, err
	}
	service, err := ssopg.NewEnforcementUpdateKeyedService(activation, deactivation, ssopg.EnforcementUpdateKeyedConfig{
		RequestKeys: c.OTP.RequestKeys, Envelope: crypto, KeyReference: scope.KeyReference,
	})
	if err != nil {
		return nil, err
	}
	native := &ssoEnforcementUpdateState{scope: scope, service: service, maximum: maximum}
	h := c.HTTPSSOEnforcementUpdate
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

func (s *ssoEnforcementUpdateState) UpdateEnforcement(ctx context.Context, b ssohttp.EnforcementUpdateBrowser, r ssohttp.EnforcementUpdateRequest) (sso.EnforcementUpdateResult, error) {
	if b.TenantID != s.scope.TenantID || string(r.OrganizationID) != s.scope.OrganizationID || !b.Network.IsValid() {
		return sso.EnforcementUpdateResult{}, sso.ErrForbidden
	}
	cookie, err := session.ParseToken(b.Cookie.Token())
	if err != nil {
		return sso.EnforcementUpdateResult{}, sso.ErrForbidden
	}
	return s.service.Update(ctx, ssopg.EnforcementUpdateKeyedRequest{
		Authentication:  ssopg.EnforcementAdminRequest{TenantID: b.TenantID, OrganizationID: r.OrganizationID, Cookie: cookie, CSRF: b.CSRF},
		ExpectedVersion: r.ExpectedVersion, Mode: r.Mode, VerifiedDomains: r.VerifiedDomains, RecoveryExclusions: r.RecoveryExclusions, Key: r.Key,
	})
}

// ObserveRecoveryExclusion returns only the authenticated administrator's own
// derived recovery exclusion for the trusted scope.
func (s *ssoEnforcementUpdateState) ObserveRecoveryExclusion(ctx context.Context, b ssohttp.EnforcementUpdateBrowser, org organization.ID) (ssohttp.EnforcementRecoveryExclusion, error) {
	if b.TenantID != s.scope.TenantID || string(org) != s.scope.OrganizationID || !b.Network.IsValid() {
		return ssohttp.EnforcementRecoveryExclusion{}, sso.ErrForbidden
	}
	cookie, err := session.ParseToken(b.Cookie.Token())
	if err != nil {
		return ssohttp.EnforcementRecoveryExclusion{}, sso.ErrForbidden
	}
	own, err := s.service.ObserveRecoveryExclusion(ctx, ssopg.EnforcementAdminRequest{TenantID: b.TenantID, OrganizationID: org, Cookie: cookie, CSRF: b.CSRF})
	if err != nil {
		return ssohttp.EnforcementRecoveryExclusion{}, err
	}
	return ssohttp.EnforcementRecoveryExclusion{UserID: own.UserID, FactorID: own.FactorID, EnrollmentVersion: own.EnrollmentVersion, FactorAuthorityVersion: own.FactorAuthorityVersion}, nil
}

// A full v1 enforcement update has five members, 128 domains and 32
// recovery exclusions of five members each: 5+128+32+160 = 325 decoder
// fields (members and array elements both count) at depth three, and at most
// about 42 KB of JSON for 253-byte domains, 128-byte IDs and maximal
// versions. Smaller transport limits would advertise a route that refuses
// every full request with 400, so composition refuses them at startup.
const (
	enforcementUpdateMinimumFields = 325
	enforcementUpdateMinimumDepth  = 3
	enforcementUpdateMinimumBytes  = 48 << 10
)

func enforcementUpdateLimitsFit(l identityhttp.Limits) bool {
	return l.MaximumFields >= enforcementUpdateMinimumFields && l.MaximumDepth >= enforcementUpdateMinimumDepth &&
		l.MaximumBodyBytes >= enforcementUpdateMinimumBytes && l.MaximumDecodedBytes >= enforcementUpdateMinimumBytes
}

func (s *Server) appendSSOEnforcementUpdateFeature(contributions []identityhttp.Feature, network identityhttp.NetworkConfig) ([]identityhttp.Feature, error) {
	f := s.state.features
	if f == nil || f.ssoEnforcementUpdate == nil || f.ssoEnforcementUpdate.admin == nil {
		return contributions, nil
	}
	native := f.ssoEnforcementUpdate
	if !enforcementUpdateLimitsFit(network.Limits) {
		return nil, identity.InvalidInputError{Field: "reference_http_sso_enforcement_update"}
	}
	feature, err := ssohttp.NewEnforcementUpdateFeature(ssohttp.EnforcementUpdateConfig{
		Network: network, TrustedOrigins: native.origins, Cookie: f.session.config.Cookie, Sessions: f.session.reader,
		Owner: native, Exclusions: native, AdminRate: native.admin, Now: time.Now, MaximumDuration: native.maximum,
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

var _ ssohttp.EnforcementUpdateOwner = (*ssoEnforcementUpdateState)(nil)
var _ ssohttp.EnforcementUpdateAdminRate = (*organizationhttp.AdminRateLimiter)(nil)
