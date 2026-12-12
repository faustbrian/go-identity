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
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	"github.com/faustbrian/go-identity/session"
)

// HTTPMFATrustedDeviceRevokeConfiguration independently selects the browser
// route. Origins must also be allowed by the selected native TOTP owner.
// The namespace and key retain the shared secret quota identity.
type HTTPMFATrustedDeviceRevokeConfiguration struct {
	TrustedOrigins []identityhttp.Origin
	RateNamespace  string
	RateKey        [32]byte
}

func (HTTPMFATrustedDeviceRevokeConfiguration) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("reference.HTTPMFATrustedDeviceRevokeConfiguration(redacted)"))
}

func (HTTPMFATrustedDeviceRevokeConfiguration) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

func (HTTPMFATrustedDeviceRevokeConfiguration) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

func (HTTPMFATrustedDeviceRevokeConfiguration) LogValue() slog.Value {
	return slog.StringValue("reference.HTTPMFATrustedDeviceRevokeConfiguration(redacted)")
}

type mfaTrustedDeviceRevokeHTTPState struct {
	config              HTTPMFATrustedDeviceRevokeConfiguration
	proofs              auth.ReauthenticationSource
	rate                *identityhttp.KeyedSecretRateLimiter
	now                 func() time.Time
	revision            authorization.Revision
	timeout, maximumAge time.Duration
}

func composeMFATrustedDeviceRevokeHTTP(c StoreConfiguration, d ReferenceDependencies, owner *mfaEnrollmentState, rate *httpRateState) (*mfaTrustedDeviceRevokeHTTPState, error) {
	if c.HTTPMFATrustedDeviceRevoke == nil {
		return nil, nil
	}
	invalid := identity.InvalidInputError{Field: "reference_http_mfa_trusted_device_revoke"}
	if owner == nil || owner.revoke == nil || owner.stepup == nil || c.MFAEnrollment == nil ||
		c.MFAEnrollment.TrustedDeviceRevoke == nil || c.MFAEnrollment.ActiveStepUp == nil ||
		c.Session == nil || c.Session.Native.Execution.Clock == nil || c.HTTPRate == nil ||
		rate == nil || c.OTP == nil || d.PostgreSQL == nil {
		return nil, invalid
	}
	selected := *c.HTTPMFATrustedDeviceRevoke
	if len(selected.TrustedOrigins) == 0 || len(selected.TrustedOrigins) > 16 {
		return nil, invalid
	}
	selected.TrustedOrigins = slices.Clone(selected.TrustedOrigins)
	for i, origin := range selected.TrustedOrigins {
		if !slices.Contains(c.MFAEnrollment.ActiveStepUp.AllowedOrigins, string(origin)) || slices.Contains(selected.TrustedOrigins[:i], origin) {
			return nil, invalid
		}
	}
	timeout := c.MFAEnrollment.Native.MaximumDuration
	source, err := mfapg.NewFactorVerificationSource(d.PostgreSQL, timeout)
	if err != nil {
		return nil, invalid
	}
	now := c.Session.Native.Execution.Clock.Now
	limiter, err := identityhttp.NewKeyedSecretRateLimiter(identityhttp.KeyedSecretRateConfig{
		Shared: rate.backend, Namespace: selected.RateNamespace, Key: selected.RateKey,
		Now: now, MaximumDuration: c.HTTPRate.MaximumDuration,
	})
	if err != nil {
		return nil, invalid
	}
	return &mfaTrustedDeviceRevokeHTTPState{
		config: selected, proofs: source, rate: limiter, now: now,
		revision: authorization.Revision(c.OTP.RequestKeys.Policy.PolicyVersion),
		timeout:  timeout, maximumAge: c.MFAEnrollment.TrustedDeviceRevoke.MaximumAge,
	}, nil
}

func (s *Server) mfaTrustedDeviceRevokeHTTPConfig(network identityhttp.NetworkConfig, f FeatureSet) (*mfahttp.TrustedDeviceRevokeConfig, error) {
	h := s.state.features.httpMFATrustedDeviceRevoke
	if h == nil {
		return nil, nil
	}
	owner, err := f.MFATrustedDeviceRevocation()
	if err != nil {
		return nil, err
	}
	sessions := s.state.features.session
	if sessions == nil {
		return nil, identity.InvalidInputError{Field: "reference_http_mfa_trusted_device_revoke"}
	}
	return &mfahttp.TrustedDeviceRevokeConfig{
		Network: network, Sessions: sessions.reader, Proofs: h.proofs, Service: owner,
		Rate: h.rate, Cookie: sessions.config.Cookie, TrustedOrigins: h.config.TrustedOrigins,
		PolicyRevision: h.revision, Now: h.now, MaximumDuration: h.timeout, MaximumAge: h.maximumAge,
	}, nil
}
