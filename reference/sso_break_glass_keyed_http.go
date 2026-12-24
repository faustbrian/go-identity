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
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

// SSOBreakGlassIssueConfiguration independently selects keyed native issuance
// for one trusted tenant and organization. The password/TOTP owner must select
// EnforcementSigninPolicy without an ungated alternative sign-in owner.
// Authorization supplies current org:sso-break-glass authority; it grants no
// enforcement-update or consumption authority. RecoveryIssuer must use the
// dedicated identity.sso.break-glass audience and independent key custody.
// RequestKeys must have a distinct deployment namespace and authorize the issue
// operation's request admission and original-result queries. Its policy version
// must match the selected session executor. MaximumTOTPAge is positive and at
// most five minutes. Install native provider, organization, capability issuance,
// request-key, preparation and expiry histories before selecting this owner.
// Construction performs no I/O or issuance. Borrowed dependencies must outlive
// the graph and support concurrent bounded calls; no consume route is selected.
type SSOBreakGlassIssueConfiguration struct {
	TenantID               identity.TenantID
	OrganizationID         string
	PolicyID, KeyReference string
	Authorization          ssopg.BreakGlassIssueAuthorization
	RecoveryIssuer         capabilitypg.IssuerConfig
	RequestKeys            kernel.RequestKeyConfig
	ReasonCommitmentKey    [32]byte
	MaximumTOTPAge         time.Duration
}

func (SSOBreakGlassIssueConfiguration) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("reference.SSOBreakGlassIssueConfiguration(redacted)"))
}

func (SSOBreakGlassIssueConfiguration) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}

func (SSOBreakGlassIssueConfiguration) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}

// HTTPSSOBreakGlassIssueConfiguration separately selects the canonical keyed
// original-cookie/CSRF issue route. Origins are exact trusted HTTPS origins.
// Leave quota fields empty to borrow a co-selected administrative limiter;
// otherwise provide its shared-backend namespace, key and bounded denial owner.
// Native selection alone mounts no route. Retries return only original receipt
// metadata, never a credential or renewed expiry.
type HTTPSSOBreakGlassIssueConfiguration struct {
	Origins        []identityhttp.Origin
	AdminNamespace string
	AdminKey       [32]byte
	Denied         func(context.Context, organizationhttp.AdminRateEvent) error
}

func (HTTPSSOBreakGlassIssueConfiguration) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("reference.HTTPSSOBreakGlassIssueConfiguration(redacted)"))
}

func (HTTPSSOBreakGlassIssueConfiguration) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}

func (HTTPSSOBreakGlassIssueConfiguration) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}

type ssoBreakGlassIssueState struct {
	scope     SSOBreakGlassIssueConfiguration
	service   *ssopg.BreakGlassIssueKeyedService
	maximum   time.Duration
	origins   []identityhttp.Origin
	admin     *organizationhttp.AdminRateLimiter
	ownsAdmin bool
}

func (s *ssoBreakGlassIssueState) close() {
	if s != nil && s.ownsAdmin {
		_ = s.admin.Close()
	}
}

func validateSSOBreakGlassIssueSelection(c StoreConfiguration) error {
	n, h := c.SSOBreakGlassIssue, c.HTTPSSOBreakGlassIssue
	invalid := identity.InvalidInputError{Field: "reference_sso_break_glass_issue"}
	if n == nil {
		if h != nil {
			return invalid
		}
		return nil
	}
	if c.Session == nil || c.OTP == nil || c.PasswordSignin == nil ||
		!validDirectorySelector(string(n.TenantID)) || !validDirectorySelector(n.OrganizationID) ||
		!validDirectorySelector(n.PolicyID) || !validDirectorySelector(n.KeyReference) ||
		nilServerDependency(n.Authorization) || n.RecoveryIssuer.Audience != "identity.sso.break-glass" ||
		n.ReasonCommitmentKey == ([32]byte{}) || n.MaximumTOTPAge <= 0 || n.MaximumTOTPAge > 5*time.Minute ||
		n.RequestKeys.Policy.PolicyVersion != c.Session.Native.Execution.PolicyVersion {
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

func composeSSOBreakGlassIssue(c StoreConfiguration, d ReferenceDependencies, crypto *envelope.Service, sessions *sessionState, rate *httpRateState, candidates []*organizationhttp.AdminRateLimiter) (*ssoBreakGlassIssueState, error) {
	if err := validateSSOBreakGlassIssueSelection(c); err != nil {
		return nil, err
	}
	if c.SSOBreakGlassIssue == nil {
		return nil, nil
	}
	invalid := identity.InvalidInputError{Field: "reference_sso_break_glass_issue"}
	if d.PostgreSQL == nil || crypto == nil || sessions == nil || sessions.cookie == nil {
		return nil, invalid
	}
	scope := *c.SSOBreakGlassIssue
	execution := c.Session.Native.Execution
	maximum := min(5*time.Second, c.Session.Native.MaximumDuration)
	validation := c.Session.Native.Validation
	validation.Clock = execution.Clock
	coordinator := c.OTP.Coordinator
	coordinator.RetainedFingerprintKeys = maps.Clone(coordinator.RetainedFingerprintKeys)
	query := scope.RequestKeys.Policy
	coordinator.QueryPolicy = &query
	coordinator.AdmissionPolicy, coordinator.FinalAuthentication = nil, nil
	issuer, err := capabilitypg.NewIssuer(scope.RecoveryIssuer)
	if err != nil {
		return nil, invalid
	}
	issue, err := ssopg.NewBreakGlassIssueService(d.PostgreSQL, ssopg.BreakGlassIssueConfig{
		Session:       sessionpg.SessionServiceConfig{Repository: execution.Repository, Profile: c.PasswordSignin.Native.Profile, Validation: validation},
		Authorization: scope.Authorization, PolicyID: scope.PolicyID, PolicyVersion: execution.PolicyVersion,
		MaximumDuration: maximum, MaximumTOTPAge: scope.MaximumTOTPAge, CSRFKeys: slices.Clone(c.Session.CSRFKeys),
		Coordinator: coordinator, Issuer: issuer, Envelope: crypto, KeyReference: scope.KeyReference, ReasonCommitmentKey: scope.ReasonCommitmentKey,
	})
	if err != nil {
		return nil, err
	}
	service, err := ssopg.NewBreakGlassIssueKeyedService(issue, ssopg.BreakGlassIssueKeyedConfig{RequestKeys: scope.RequestKeys})
	if err != nil {
		return nil, err
	}
	native := &ssoBreakGlassIssueState{scope: scope, service: service, maximum: maximum}
	h := c.HTTPSSOBreakGlassIssue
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

func (s *ssoBreakGlassIssueState) IssueBreakGlass(ctx context.Context, b ssohttp.BreakGlassIssueBrowser, r ssohttp.BreakGlassIssueRequest) (ssohttp.BreakGlassIssueResult, error) {
	if b.TenantID != s.scope.TenantID || string(r.OrganizationID) != s.scope.OrganizationID || !b.Network.IsValid() {
		return ssohttp.BreakGlassIssueResult{}, sso.ErrForbidden
	}
	cookie, err := session.ParseToken(b.Cookie.Token())
	if err != nil {
		return ssohttp.BreakGlassIssueResult{}, sso.ErrForbidden
	}
	result, err := s.service.Issue(ctx, ssopg.BreakGlassIssueKeyedRequest{
		Authentication: ssopg.EnforcementAdminRequest{TenantID: b.TenantID, OrganizationID: r.OrganizationID, Cookie: cookie, CSRF: b.CSRF},
		PolicyVersion:  r.PolicyVersion, Recipient: r.Recipient, Reason: r.Reason, ExpiresAt: r.ExpiresAt, Key: r.Key,
	})
	out := ssohttp.BreakGlassIssueResult{Receipt: result.Receipt, AuditID: result.Issue.AuditID, ExpiresAt: result.Issue.ExpiresAt}
	if err == nil && !out.ExpiresAt.IsZero() {
		out.Reveal = result.Issue.Reveal
	}
	return out, err
}

func (s *Server) appendSSOBreakGlassIssueFeature(contributions []identityhttp.Feature, network identityhttp.NetworkConfig) ([]identityhttp.Feature, error) {
	f := s.state.features
	if f == nil || f.ssoBreakGlassIssue == nil || f.ssoBreakGlassIssue.admin == nil {
		return contributions, nil
	}
	native := f.ssoBreakGlassIssue
	feature, err := ssohttp.NewBreakGlassIssueFeature(ssohttp.BreakGlassIssueConfig{
		Network: network, TrustedOrigins: native.origins, Cookie: f.session.config.Cookie, Sessions: f.session.reader,
		Owner: native, AdminRate: native.admin, Now: time.Now, MaximumDuration: native.maximum,
	})
	if err != nil {
		return nil, err
	}
	return s.appendSSOProviderRegistrationContribution(contributions, feature)
}

var _ ssohttp.BreakGlassIssueOwner = (*ssoBreakGlassIssueState)(nil)
var _ ssohttp.BreakGlassIssueAdminRate = (*organizationhttp.AdminRateLimiter)(nil)
