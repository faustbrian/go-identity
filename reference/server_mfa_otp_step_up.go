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
	"github.com/faustbrian/go-identity/session"
)

// HTTPMFAOTPActiveStepUpConfiguration independently selects the
// authenticated X-MFA-Variant: step-up arms of the OTP send and verify
// routes. MFAOTPEnrollment.ActiveStepUp, sessions and the shared strict
// rate owner are required. Purposes must be ones the native OTP step-up
// issues, deletion included where it is composed. Origins must be exact
// native allowed origins; namespace/key retain stable shared quota identity.
type HTTPMFAOTPActiveStepUpConfiguration struct {
	Purposes              []auth.Purpose
	TrustedOrigins        []identityhttp.Origin
	VerificationNamespace string
	VerificationKey       [32]byte
}

// Format redacts rate keys and deployment policy.
func (HTTPMFAOTPActiveStepUpConfiguration) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("reference.HTTPMFAOTPActiveStepUpConfiguration(redacted)"))
}

// MarshalJSON rejects implicit key/configuration export.
func (HTTPMFAOTPActiveStepUpConfiguration) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// MarshalText rejects implicit configuration export.
func (HTTPMFAOTPActiveStepUpConfiguration) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// LogValue returns only a fixed marker.
func (HTTPMFAOTPActiveStepUpConfiguration) LogValue() slog.Value {
	return slog.StringValue("reference.HTTPMFAOTPActiveStepUpConfiguration(redacted)")
}

type mfaOTPActiveStepUpHTTPState struct {
	config   HTTPMFAOTPActiveStepUpConfiguration
	rate     *identityhttp.ChallengeVerificationRateLimiter
	send     *identityhttp.AuthRateLimiter
	now      func() time.Time
	revision authorization.Revision
	timeout  time.Duration
}

func composeMFAOTPActiveStepUpHTTP(c StoreConfiguration, owner *mfaOTPEnrollmentState, rate *httpRateState) (*mfaOTPActiveStepUpHTTPState, error) {
	if c.HTTPMFAOTPActiveStepUp == nil {
		return nil, nil
	}
	invalid := identity.InvalidInputError{Field: "reference_http_mfa_otp_step_up"}
	if owner == nil || owner.active == nil || c.MFAOTPEnrollment == nil || c.MFAOTPEnrollment.ActiveStepUp == nil || c.Session == nil || c.Session.Native.Execution.Clock == nil || c.HTTPRate == nil || rate == nil || rate.limiter == nil || c.OTP == nil {
		return nil, invalid
	}
	native := c.MFAOTPEnrollment.ActiveStepUp.Native
	h := *c.HTTPMFAOTPActiveStepUp
	if len(h.Purposes) == 0 || len(h.Purposes) > 6 {
		return nil, invalid
	}
	h.Purposes = slices.Clone(h.Purposes)
	for i, purpose := range h.Purposes {
		// HTTP selection cannot grant a purpose the native OTP step-up
		// withholds: factor update is its default when none is selected.
		issued := slices.Contains(native.AllowedPurposes, purpose) || len(native.AllowedPurposes) == 0 && purpose == "identity.mfa.factor-update"
		switch purpose {
		case "identity.mfa.factor-update", "identity.mfa.disable", "identity.mfa.recovery-regenerate":
		case "identity.organization.archive", "identity.organization.restore", "identity.organization.delete", "identity.organization.owner-transfer":
			issued = slices.Contains(native.OrganizationActions, purpose)
		default:
			return nil, invalid
		}
		if !issued || slices.Contains(h.Purposes[:i], purpose) {
			return nil, invalid
		}
	}
	if len(h.TrustedOrigins) == 0 || len(h.TrustedOrigins) > 16 {
		return nil, invalid
	}
	h.TrustedOrigins = slices.Clone(h.TrustedOrigins)
	for i, origin := range h.TrustedOrigins {
		if !slices.Contains(native.AllowedOrigins, string(origin)) || slices.Contains(h.TrustedOrigins[:i], origin) {
			return nil, invalid
		}
	}
	now := c.Session.Native.Execution.Clock.Now
	limiter, err := identityhttp.NewChallengeVerificationRateLimiter(identityhttp.ChallengeVerificationRateConfig{Shared: rate.backend, Namespace: h.VerificationNamespace, Key: h.VerificationKey, Now: now, MaximumDuration: c.HTTPRate.MaximumDuration})
	if err != nil {
		return nil, invalid
	}
	return &mfaOTPActiveStepUpHTTPState{config: h, rate: limiter, send: rate.limiter, now: now, revision: authorization.Revision(c.OTP.RequestKeys.Policy.PolicyVersion), timeout: c.MFAOTPEnrollment.Native.MaximumDuration}, nil
}

func (s *Server) mfaOTPActiveStepUpHTTPConfig(network identityhttp.NetworkConfig, f FeatureSet) (*mfahttp.OTPActiveStepUpConfig, error) {
	h := s.state.features.httpMFAOTPActiveStepUp
	if h == nil {
		return nil, nil
	}
	owner, err := f.MFAOTPActiveStepUp()
	if err != nil {
		return nil, err
	}
	native, ok := owner.(mfahttp.OTPActiveStepUpService)
	if !ok || s.state.features.session == nil {
		return nil, identity.InvalidInputError{Field: "reference_http_mfa_otp_step_up"}
	}
	sessions := s.state.features.session
	return &mfahttp.OTPActiveStepUpConfig{Purposes: h.config.Purposes, Network: network, Sessions: sessions.reader, Service: native, SendRate: h.send, VerifyRate: h.rate, Cookie: sessions.config.Cookie, TrustedOrigins: h.config.TrustedOrigins, PolicyRevision: h.revision, Now: h.now, MaximumDuration: h.timeout}, nil
}
