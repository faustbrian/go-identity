package reference

import (
	"context"
	"fmt"
	"net/http"
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	organizationhttp "github.com/faustbrian/go-identity/http/organization"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	ssohttp "github.com/faustbrian/go-identity/http/sso"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	organization "github.com/faustbrian/go-organization"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

// HTTPSSOBreakGlassConsumeConfiguration independently enables the existing
// preauth route's sso-recovery method and canonical original-grant consume
// operation. RequestKeys must use a distinct retained deployment namespace and
// authorize canonical consume admission and original-result queries. The native
// consumer and HTTPPreAuth must select the same trusted HTTPS origin. No caller
// command or retry key is accepted. Leave admin fields empty to reuse a selected
// shared administrative limiter; otherwise configure its own shared namespace,
// key and bounded denial owner. It does not expose enforcement mutation.
type HTTPSSOBreakGlassConsumeConfiguration struct {
	RequestKeys    kernel.RequestKeyConfig
	KeyReference   string
	AdminNamespace string
	AdminKey       [32]byte
	Denied         func(context.Context, organizationhttp.AdminRateEvent) error
}

func (HTTPSSOBreakGlassConsumeConfiguration) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("reference.HTTPSSOBreakGlassConsumeConfiguration(redacted)"))
}
func (HTTPSSOBreakGlassConsumeConfiguration) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (HTTPSSOBreakGlassConsumeConfiguration) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}

type httpSSOBreakGlassConsumeState struct {
	canonical *ssopg.BreakGlassConsumeCanonicalService
	admin     *organizationhttp.AdminRateLimiter
	ownsAdmin bool
	maximum   time.Duration
	version   uint64
}

func (s *httpSSOBreakGlassConsumeState) close() {
	if s != nil && s.ownsAdmin {
		_ = s.admin.Close()
	}
}

func validateHTTPSSOBreakGlassConsumeSelection(c StoreConfiguration) error {
	h := c.HTTPSSOBreakGlassConsume
	if h == nil {
		return nil
	}
	invalid := identity.InvalidInputError{Field: "reference_http_sso_break_glass_consume"}
	if c.SSOBreakGlassConsume == nil || c.Session == nil || c.OTP == nil || c.OTP.PreAuth == nil ||
		c.HTTPPreAuth == nil || c.HTTPRate == nil || !validDirectorySelector(h.KeyReference) ||
		h.RequestKeys.Policy.PolicyVersion != c.Session.Native.Execution.PolicyVersion ||
		c.SSOBreakGlassConsume.Origin != c.OTP.PreAuth.Origin {
		return invalid
	}
	return validateSSOBreakGlassConsumeSelection(c)
}

func composeHTTPSSOBreakGlassConsume(c StoreConfiguration, crypto *envelope.Service, native *ssoBreakGlassConsumeState, rate *httpRateState, candidates []*organizationhttp.AdminRateLimiter) (*httpSSOBreakGlassConsumeState, error) {
	if err := validateHTTPSSOBreakGlassConsumeSelection(c); err != nil {
		return nil, err
	}
	if c.HTTPSSOBreakGlassConsume == nil {
		return nil, nil
	}
	invalid := identity.InvalidInputError{Field: "reference_http_sso_break_glass_consume"}
	if native == nil || native.service == nil || crypto == nil || rate == nil {
		return nil, invalid
	}
	h := *c.HTTPSSOBreakGlassConsume
	canonical, err := ssopg.NewBreakGlassConsumeCanonicalService(native.service, ssopg.BreakGlassConsumeCanonicalConfig{
		RequestKeys: h.RequestKeys, Envelope: crypto, KeyReference: h.KeyReference,
	})
	if err != nil {
		return nil, err
	}
	admin, owns, err := selectReferenceAdminRate(organizationhttp.AdminRateConfig{
		Shared: rate.backend, Namespace: h.AdminNamespace, Key: h.AdminKey, Denied: h.Denied,
		Now: time.Now, MaximumDuration: c.HTTPRate.MaximumDuration,
	}, candidates)
	if err != nil {
		return nil, invalid
	}
	return &httpSSOBreakGlassConsumeState{canonical: canonical, admin: admin, ownsAdmin: owns,
		maximum: min(5*time.Second, c.Session.Native.MaximumDuration, c.OTP.Timeout), version: c.Session.Native.Execution.PolicyVersion}, nil
}

type referenceSSOBreakGlassConsumeHTTP struct{ state *storeState }

func (a referenceSSOBreakGlassConsumeHTTP) BeginSSORecoveryPreAuth(ctx context.Context, r sessionhttp.SSORecoveryPreAuthRequest) (sessionhttp.SSORecoveryPreAuthResult, error) {
	if a.state == nil || a.state.features == nil || a.state.features.httpSSOBreakGlassConsume == nil {
		return sessionhttp.SSORecoveryPreAuthResult{}, identity.UnavailableError{}
	}
	owner := SSOBreakGlassConsumeService{state: a.state}
	result, err := owner.BeginBreakGlassRecovery(ctx, ssopg.BreakGlassBeginRequest{
		TenantID: r.TenantID, OrganizationID: organization.ID(r.OrganizationID), PolicyVersion: r.PolicyVersion,
		Origin: r.Origin, Proof: r.Proof, CommandID: r.CommandID,
	})
	out := sessionhttp.SSORecoveryPreAuthResult{CommandID: result.CommandID, CommitOutcome: result.CommitOutcome, Flow: result.Flow, Replayed: result.Replayed, RetryAfter: result.RetryAfter}
	if err == nil && result.delivery != nil {
		out.Reveal = result.Reveal
	}
	return out, err
}

func referenceBreakGlassObservationRequest(r ssohttp.BreakGlassConsumeRequest) ssopg.BreakGlassConsumeObservationRequest {
	return ssopg.BreakGlassConsumeObservationRequest{TenantID: r.TenantID, OrganizationID: r.OrganizationID,
		PolicyVersion: r.PolicyVersion, Origin: r.Origin, Proof: r.Proof, PreAuthID: r.PreAuthID, Cookie: r.Cookie}
}

func (a referenceSSOBreakGlassConsumeHTTP) ObserveBreakGlassConsume(ctx context.Context, r ssohttp.BreakGlassConsumeRequest) (ssohttp.BreakGlassConsumeObservation, error) {
	owner := SSOBreakGlassConsumeService{state: a.state}
	w, done, native, err := owner.enter(ctx, r.TenantID, string(r.OrganizationID))
	if err != nil {
		return ssohttp.BreakGlassConsumeObservation{}, err
	}
	defer done()
	if a.state.features.httpSSOBreakGlassConsume == nil {
		return ssohttp.BreakGlassConsumeObservation{}, identity.UnavailableError{}
	}
	observation, err := native.ObserveBreakGlassConsume(w, referenceBreakGlassObservationRequest(r))
	return ssohttp.BreakGlassConsumeObservation{Recipient: observation.Recipient, ExpiresAt: observation.ExpiresAt}, err
}

func (a referenceSSOBreakGlassConsumeHTTP) ConsumeBreakGlass(ctx context.Context, r ssohttp.BreakGlassConsumeRequest) (ssohttp.BreakGlassConsumeResult, error) {
	owner := SSOBreakGlassConsumeService{state: a.state}
	w, done, _, err := owner.enter(ctx, r.TenantID, string(r.OrganizationID))
	if err != nil {
		return ssohttp.BreakGlassConsumeResult{}, err
	}
	defer done()
	selected := a.state.features.httpSSOBreakGlassConsume
	if selected == nil || selected.canonical == nil {
		return ssohttp.BreakGlassConsumeResult{}, identity.UnavailableError{}
	}
	result, err := selected.canonical.Consume(w, referenceBreakGlassObservationRequest(r))
	// The native canonical owner alone decides whether this invocation is the
	// acknowledged original winner. Historical and unknown receipts never gain
	// a new command, another execution attempt or credential disclosure here.
	if err != nil || w.Err() != nil || result.Receipt.Outcome != identity.CommitOutcomeCommitted ||
		result.Consume.SessionID == "" || result.Consume.AuditID == "" || result.Consume.ExpiresAt.IsZero() {
		if err == nil {
			err = identity.UnavailableError{}
		}
		return ssohttp.BreakGlassConsumeResult{}, err
	}
	deadline, _ := w.Deadline()
	guarded := SSOBreakGlassConsumeResult{AuditID: result.Consume.AuditID, SessionID: result.Consume.SessionID, ExpiresAt: result.Consume.ExpiresAt,
		delivery: &ssoBreakGlassConsumeDelivery{guard: ssoBreakGlassDisclosure{state: a.state, tenant: r.TenantID, original: ctx, deadline: deadline}, native: result.Consume}}
	return ssohttp.BreakGlassConsumeResult{RecoverySessionID: guarded.SessionID, AuditID: guarded.AuditID, ExpiresAt: guarded.ExpiresAt, Reveal: guarded.Reveal}, nil
}

func (s *Server) configureSSOBreakGlassRecoveryPreAuth(c *sessionhttp.PreAuthConfig) error {
	if s.state.features.httpSSOBreakGlassConsume == nil {
		return nil
	}
	native := s.state.features.ssoBreakGlassConsume
	if c == nil || native == nil || native.scope.Origin != string(c.Origin) {
		return identity.InvalidInputError{Field: "reference_http_sso_break_glass_consume"}
	}
	c.SSORecovery = &sessionhttp.SSORecoveryPreAuthConfig{Owner: referenceSSOBreakGlassConsumeHTTP{state: s.state},
		PolicyID: native.scope.PolicyID, PolicyVersion: s.state.features.httpSSOBreakGlassConsume.version}
	return nil
}

func (s *Server) appendSSOBreakGlassConsumeFeature(contributions []identityhttp.Feature, network identityhttp.NetworkConfig) ([]identityhttp.Feature, error) {
	selected := s.state.features.httpSSOBreakGlassConsume
	if selected == nil {
		return contributions, nil
	}
	native := s.state.features.ssoBreakGlassConsume
	if native == nil {
		return nil, identity.InvalidInputError{Field: "reference_http_sso_break_glass_consume"}
	}
	cookie, err := session.NewCookiePolicy(session.CookieConfig{Name: "__Host-identity_sso_recovery", SameSite: http.SameSiteStrictMode})
	if err != nil {
		return nil, err
	}
	csrf, err := session.NewCSRFCookiePolicy(session.CookieConfig{Name: "__Host-identity_sso_recovery_csrf", SameSite: http.SameSiteStrictMode})
	if err != nil {
		return nil, err
	}
	feature, err := ssohttp.NewBreakGlassConsumeFeature(ssohttp.BreakGlassConsumeConfig{
		Network: network, TenantID: native.scope.TenantID, Origin: identityhttp.Origin(native.scope.Origin), Cookie: cookie, CSRFCookie: csrf,
		AdminRate: selected.admin, Owner: referenceSSOBreakGlassConsumeHTTP{state: s.state}, Now: time.Now, MaximumDuration: selected.maximum,
	})
	if err != nil {
		return nil, err
	}
	return s.appendSSOProviderRegistrationContribution(contributions, feature)
}

var _ sessionhttp.SSORecoveryPreAuthOwner = referenceSSOBreakGlassConsumeHTTP{}
var _ ssohttp.BreakGlassConsumeOwner = referenceSSOBreakGlassConsumeHTTP{}
var _ ssohttp.BreakGlassConsumeAdminRate = (*organizationhttp.AdminRateLimiter)(nil)
