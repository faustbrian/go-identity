package reference

import (
	"fmt"
	"log/slog"
	"slices"
	"time"

	auth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	mfahttp "github.com/faustbrian/go-identity/http/mfa"
	"github.com/faustbrian/go-identity/mfa"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	"github.com/faustbrian/go-identity/session"
)

// HTTPMFASecurityKeyStepUpConfiguration independently selects the
// authenticated X-MFA-Variant: step-up arms of the security-key assertion
// options and verify routes. SecurityKeys.StepUp, sessions and the shared
// strict rate owner are required. Purposes must be organization owner
// actions the native step-up issues, identity.mfa.factor-update when
// SecurityKeys.Removal is selected, or identity.mfa.disable when
// SecurityKeys.Disable is. Origins must be the native WebAuthn
// relying party's origins; namespace/key retain stable shared quota identity.
type HTTPMFASecurityKeyStepUpConfiguration struct {
	Purposes              []auth.Purpose
	TrustedOrigins        []identityhttp.Origin
	VerificationNamespace string
	VerificationKey       [32]byte
}

// Format redacts rate keys and deployment policy.
func (HTTPMFASecurityKeyStepUpConfiguration) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("reference.HTTPMFASecurityKeyStepUpConfiguration(redacted)"))
}

// MarshalJSON rejects implicit key/configuration export.
func (HTTPMFASecurityKeyStepUpConfiguration) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// MarshalText rejects implicit configuration export.
func (HTTPMFASecurityKeyStepUpConfiguration) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// LogValue returns only a fixed marker.
func (HTTPMFASecurityKeyStepUpConfiguration) LogValue() slog.Value {
	return slog.StringValue("reference.HTTPMFASecurityKeyStepUpConfiguration(redacted)")
}

type mfaSecurityKeyStepUpHTTPState struct {
	config   HTTPMFASecurityKeyStepUpConfiguration
	rate     *identityhttp.ChallengeVerificationRateLimiter
	options  *identityhttp.AuthRateLimiter
	now      func() time.Time
	revision authorization.Revision
	timeout  time.Duration
}

func composeMFASecurityKeyStepUpHTTP(c StoreConfiguration, owner *mfapg.SecurityKeyActiveStepUpService, removal *mfapg.SecurityKeyFactorUpdateService, disable *mfapg.SecurityKeyDisableService, rate *httpRateState) (*mfaSecurityKeyStepUpHTTPState, error) {
	if c.HTTPMFASecurityKeyStepUp == nil {
		return nil, nil
	}
	invalid := identity.InvalidInputError{Field: "reference_http_mfa_security_key_step_up"}
	if owner == nil || c.SecurityKeys == nil || c.SecurityKeys.StepUp == nil || c.Session == nil || c.Session.Native.Execution.Clock == nil || c.HTTPRate == nil || rate == nil || rate.limiter == nil || c.OTP == nil {
		return nil, invalid
	}
	native := c.SecurityKeys.StepUp.Native
	h := *c.HTTPMFASecurityKeyStepUp
	if len(h.Purposes) == 0 || len(h.Purposes) > 6 || len(h.TrustedOrigins) == 0 || len(h.TrustedOrigins) > 16 {
		return nil, invalid
	}
	h.Purposes = slices.Clone(h.Purposes)
	for i, purpose := range h.Purposes {
		// HTTP selection cannot grant an action the native step-up withholds.
		factorUpdate := purpose == mfa.SecurityKeyFactorUpdatePurpose && native.FactorUpdate && removal != nil
		disables := purpose == mfa.SecurityKeyDisablePurpose && native.Disable && disable != nil
		if !slices.Contains(native.OrganizationActions, purpose) && !factorUpdate && !disables || slices.Contains(h.Purposes[:i], purpose) {
			return nil, invalid
		}
	}
	h.TrustedOrigins = slices.Clone(h.TrustedOrigins)
	for i, origin := range h.TrustedOrigins {
		if !slices.Contains(native.Protocol.RelyingParty.Origins, string(origin)) || slices.Contains(h.TrustedOrigins[:i], origin) {
			return nil, invalid
		}
	}
	now := c.Session.Native.Execution.Clock.Now
	limiter, err := identityhttp.NewChallengeVerificationRateLimiter(identityhttp.ChallengeVerificationRateConfig{Shared: rate.backend, Namespace: h.VerificationNamespace, Key: h.VerificationKey, Now: now, MaximumDuration: c.HTTPRate.MaximumDuration})
	if err != nil {
		return nil, invalid
	}
	return &mfaSecurityKeyStepUpHTTPState{config: h, rate: limiter, options: rate.limiter, now: now, revision: authorization.Revision(c.OTP.RequestKeys.Policy.PolicyVersion), timeout: native.MaximumDuration}, nil
}

func (s *Server) mfaSecurityKeyStepUpHTTPConfig(network identityhttp.NetworkConfig, f FeatureSet) (*mfahttp.SecurityKeyStepUpConfig, error) {
	h := s.state.features.httpMFASecurityKeyStepUp
	if h == nil {
		return nil, nil
	}
	owner, err := f.MFASecurityKeyStepUp()
	if err != nil {
		return nil, err
	}
	if s.state.features.session == nil {
		return nil, identity.InvalidInputError{Field: "reference_http_mfa_security_key_step_up"}
	}
	sessions := s.state.features.session
	return &mfahttp.SecurityKeyStepUpConfig{Purposes: h.config.Purposes, Network: network, Sessions: sessions.reader, Service: owner, OptionsRate: h.options, VerifyRate: h.rate, Cookie: sessions.config.Cookie, TrustedOrigins: h.config.TrustedOrigins, PolicyRevision: h.revision, Now: h.now, MaximumDuration: h.timeout}, nil
}
