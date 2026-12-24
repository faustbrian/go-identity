package reference

import (
	"context"
	"fmt"
	"reflect"
	"slices"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	phonehttp "github.com/faustbrian/go-identity/http/phone"
	kernel "github.com/faustbrian/go-identity/postgres"
)

// HTTPPhonePasswordResetConfiguration independently selects request/completion
// and the named phone-reset original recovery-browser method. Native recovery,
// HTTPPreAuth with its signed browser device and the shared strong HTTP rate
// backend are mandatory. Actor/revision are trusted deployment values, never
// body input. Nil contributes no routes or metadata and selects no fallback.
type HTTPPhonePasswordResetConfiguration struct {
	ActorID        identity.ActorID
	PolicyRevision authorization.Revision
	// ReportSendLimited answers a request the number's send family refused
	// with 429 and Retry-After. It requires PhonePasswordReset.Request
	// Suppression: without it only registered numbers are limited, so the 429
	// would reveal them, and composition refuses it.
	ReportSendLimited bool
}

type phonePasswordResetHTTPState struct {
	config   HTTPPhonePasswordResetConfiguration
	original *preAuthHTTPState
	rate     *identityhttp.ChallengeVerificationRateLimiter
	locales  *phonehttp.PasswordResetDeliveryLocaleConfig
}

func composePhonePasswordResetHTTP(c StoreConfiguration, native *phonePasswordResetState, original *preAuthHTTPState, shared *httpRateState) (*phonePasswordResetHTTPState, error) {
	if c.HTTPPhonePasswordReset == nil {
		return nil, nil
	}
	invalid := identity.InvalidInputError{Field: "reference_http_phone_password_reset"}
	if c.PhonePasswordReset == nil || native == nil || original == nil || original.device == nil || shared == nil || c.HTTPRate == nil || c.PasswordSignin == nil {
		return nil, invalid
	}
	p := *c.HTTPPhonePasswordReset
	if err := validatePhoneResetReportSendLimited(c); err != nil || p.ReportSendLimited && !native.suppression {
		return nil, identity.InvalidInputError{Field: "reference_http_phone_password_reset_report_send_limited_requires_suppression"}
	}
	pre := native.preauthConfig
	if p.ActorID == "" || p.PolicyRevision == 0 || c.PasswordSignin.Native.Coordinator.QueryPolicy == nil || uint64(p.PolicyRevision) != c.PasswordSignin.Native.Coordinator.QueryPolicy.PolicyVersion || pre.FlowTTL != 5*time.Minute || pre.Origin != original.deployment.Origin {
		return nil, invalid
	}
	privateCookie, err := pre.Cookie.DeletionAttributes()
	if err != nil {
		return nil, invalid
	}
	sharedCookie, err := original.deployment.Cookie.DeletionAttributes()
	if err != nil || !reflect.DeepEqual(privateCookie, sharedCookie) {
		return nil, invalid
	}
	var locales *phonehttp.PasswordResetDeliveryLocaleConfig
	if delivery := c.PhonePasswordReset.Request.Delivery; delivery.RequestLocales {
		if len(delivery.Locales) == 0 || len(delivery.Locales) > 8 {
			return nil, invalid
		}
		locales = &phonehttp.PasswordResetDeliveryLocaleConfig{
			SupportedLocales: slices.Clone(delivery.Locales),
			DefaultLocale:    delivery.Locales[0],
		}
	}
	limiter, err := identityhttp.NewChallengeVerificationRateLimiter(identityhttp.ChallengeVerificationRateConfig{Shared: shared.backend, Namespace: c.HTTPRate.Namespace, Key: c.HTTPRate.IdentifierKey, Now: time.Now, MaximumDuration: c.HTTPRate.MaximumDuration})
	if err != nil {
		return nil, err
	}
	originalCopy := *original
	device := *original.device
	device.Keys = slices.Clone(device.Keys)
	originalCopy.device = &device
	return &phonePasswordResetHTTPState{config: p, original: &originalCopy, rate: limiter, locales: locales}, nil
}

func (h *phonePasswordResetHTTPState) close() {
	if h != nil && h.rate != nil {
		_ = h.rate.Close()
	}
}

// validatePhoneResetReportSendLimited refuses the HTTP send-limited 429
// unless the native owner answers numbers with and without an eligible
// account alike: without Suppression only registered numbers are limited.
func validatePhoneResetReportSendLimited(c StoreConfiguration) error {
	if c.HTTPPhonePasswordReset == nil || !c.HTTPPhonePasswordReset.ReportSendLimited {
		return nil
	}
	if c.PhonePasswordReset == nil || !c.PhonePasswordReset.Request.Suppression {
		return identity.InvalidInputError{Field: "reference_http_phone_password_reset_report_send_limited_requires_suppression"}
	}
	return nil
}

func (s *Server) phonePasswordResetFeature(network identityhttp.NetworkConfig, f FeatureSet) (*identityhttp.Feature, error) {
	h := s.state.features.httpPhonePasswordReset
	if h == nil {
		return nil, nil
	}
	owner, err := f.PhonePasswordReset()
	if err != nil {
		return nil, err
	}
	native := s.state.features.phonePasswordReset
	feature, err := phonehttp.NewPasswordResetFeature(phonehttp.PasswordResetConfig{Network: network, Service: owner, Risk: owner, Source: owner, NumberPolicy: native.policy, DeliveryRate: s.state.httpRate.limiter, CompletionRate: h.rate, Cookie: native.preauthConfig.Cookie, Origin: identityhttp.Origin(native.preauthConfig.Origin), Device: *h.original.device, ActorID: h.config.ActorID, PolicyRevision: h.config.PolicyRevision, Now: time.Now, MaximumDuration: s.state.features.timeout, DeliveryLocales: h.locales, ReportSendLimited: h.config.ReportSendLimited})
	if err != nil {
		return nil, err
	}
	return &feature, nil
}

func (HTTPPhonePasswordResetConfiguration) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("reference.HTTPPhonePasswordResetConfiguration(redacted)"))
}
func (HTTPPhonePasswordResetConfiguration) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "sensitive_serialization"}
}
func (HTTPPhonePasswordResetConfiguration) MarshalText() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "sensitive_serialization"}
}

// requirePhoneResetSendLimitedPolicy refuses startup unless, for every
// configured tenant, the graph's risk query and admission policies allow the
// suppressed request's identity.risk.evaluate on identity.anonymous-flow as
// well as on identity.user, and the command query and admission policies
// allow its identity.phone.password-reset-request on identity.anonymous-flow.
// Each check is decided at its own policy's version. Without
// them an absent number's request fails before it charges its send family,
// so a 429 would be answered only for registered numbers.
func requirePhoneResetSendLimitedPolicy(ctx context.Context, native *phonePasswordResetState, h *phonePasswordResetHTTPState, tenants []string) error {
	refused := identity.UnavailableError{}
	if ctx == nil || native == nil || h == nil || !h.config.ReportSendLimited {
		return nil
	}
	if !native.suppression || len(native.commandPolicies) != 2 || len(native.riskPolicies) != 2 || len(tenants) == 0 {
		return refused
	}
	const probe = "AAAAAAAAAAAAAAAAAAAAAA"
	type check struct {
		policy   *kernel.CommandQueryPolicy
		action   authorization.Action
		resource authorization.Resource
	}
	var checks []check
	for _, policy := range native.riskPolicies {
		checks = append(checks,
			check{policy, "identity.risk.evaluate", authorization.Resource{Type: "identity.anonymous-flow", ID: probe}},
			check{policy, "identity.risk.evaluate", authorization.Resource{Type: "identity.user", ID: probe}})
	}
	for _, policy := range native.commandPolicies {
		checks = append(checks, check{policy, "identity.phone.password-reset-request", authorization.Resource{Type: "identity.anonymous-flow", ID: probe}})
	}
	for _, tenant := range tenants {
		for _, c := range checks {
			if c.policy == nil || c.policy.Authorization == nil {
				return refused
			}
			revision := authorization.Revision(c.policy.PolicyVersion)
			request := authorization.DecisionContext{CorrelationID: probe, PolicyRevision: revision, Request: authorization.Request{Tenant: authorization.TenantID(tenant), Subject: authorization.Subject{Kind: authorization.SubjectServiceAccount, ID: authorization.SubjectID(h.config.ActorID)}, Action: c.action, Resource: c.resource}}
			decision, err := c.policy.Authorization.Decide(ctx, request)
			if err != nil || decision.Outcome != authorization.Allow || decision.Revision != revision {
				return refused
			}
		}
	}
	return nil
}
