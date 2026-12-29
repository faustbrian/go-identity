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

// HTTPMFADisableConfiguration independently selects native cookie-only disable.
// It requires actual selected disable/session/proof/rate owners, not factor-
// update or step-up HTTP. Trusted origins must match exact native origins.
type HTTPMFADisableConfiguration struct {
	TrustedOrigins []identityhttp.Origin
	RateNamespace  string
	RateKey        [32]byte
	// SecurityKeyDisable routes security-key step-up proofs on this route to
	// the selected SecurityKeys.Disable owner. Without MFAEnrollment.Disable
	// the route is security-key only and TrustedOrigins must be among the
	// security-key relying party's origins. The route has one proof-age
	// bound, so beside TOTP disable it is the stricter of
	// MFAEnrollment.Disable.MaximumAge and SecurityKeys.Disable.MaximumAge,
	// for TOTP proofs too.
	SecurityKeyDisable bool
}

type mfaDisableHTTPState struct {
	config              HTTPMFADisableConfiguration
	proofs              auth.ReauthenticationSource
	securityKeyProofs   auth.ReauthenticationSource
	rate                *identityhttp.KeyedSecretRateLimiter
	now                 func() time.Time
	revision            authorization.Revision
	timeout, maximumAge time.Duration
}

func composeMFADisableHTTP(c StoreConfiguration, d ReferenceDependencies, owner *mfaEnrollmentState, keys *mfapg.SecurityKeyDisableService, rate *httpRateState) (*mfaDisableHTTPState, error) {
	if c.HTTPMFADisable == nil {
		return nil, nil
	}
	invalid := identity.InvalidInputError{Field: "reference_http_mfa_disable"}
	h := *c.HTTPMFADisable
	if owner == nil {
		owner = &mfaEnrollmentState{}
	}
	// Without the TOTP disable owner the route is security-key only.
	keysOnly := h.SecurityKeyDisable && owner.disable == nil
	if !keysOnly && (owner.disable == nil || owner.stepup == nil || c.MFAEnrollment == nil || c.MFAEnrollment.Disable == nil || c.MFAEnrollment.ActiveStepUp == nil) {
		return nil, invalid
	}
	if c.Session == nil || c.Session.Native.Execution.Clock == nil || c.HTTPRate == nil || rate == nil || c.OTP == nil || d.PostgreSQL == nil {
		return nil, invalid
	}
	if h.SecurityKeyDisable && (keys == nil || c.SecurityKeys == nil || c.SecurityKeys.StepUp == nil || c.SecurityKeys.Disable == nil) {
		return nil, invalid
	}
	if len(h.TrustedOrigins) < 1 || len(h.TrustedOrigins) > 16 {
		return nil, invalid
	}
	// Origins are the selected owners' own: the TOTP step-up's, or for a
	// security-key-only route the WebAuthn relying party's.
	var origins []string
	if keysOnly {
		origins = c.SecurityKeys.StepUp.Native.Protocol.RelyingParty.Origins
	} else {
		origins = c.MFAEnrollment.ActiveStepUp.AllowedOrigins
	}
	h.TrustedOrigins = slices.Clone(h.TrustedOrigins)
	for i, origin := range h.TrustedOrigins {
		if !slices.Contains(origins, string(origin)) || slices.Contains(h.TrustedOrigins[:i], origin) {
			return nil, invalid
		}
	}
	now := c.Session.Native.Execution.Clock.Now
	limiter, err := identityhttp.NewKeyedSecretRateLimiter(identityhttp.KeyedSecretRateConfig{Shared: rate.backend, Namespace: h.RateNamespace, Key: h.RateKey, Now: now, MaximumDuration: c.HTTPRate.MaximumDuration})
	if err != nil {
		return nil, invalid
	}
	state := &mfaDisableHTTPState{config: h, rate: limiter, now: now, revision: authorization.Revision(c.OTP.RequestKeys.Policy.PolicyVersion)}
	if !keysOnly {
		if state.proofs, err = mfapg.NewFactorVerificationSource(d.PostgreSQL, c.MFAEnrollment.Native.MaximumDuration); err != nil {
			_ = limiter.Close()
			return nil, invalid
		}
		state.timeout, state.maximumAge = c.MFAEnrollment.Native.MaximumDuration, c.MFAEnrollment.Disable.MaximumAge
	}
	if h.SecurityKeyDisable {
		step := c.SecurityKeys.StepUp.Native
		timeout := step.MaximumDuration
		if !keysOnly {
			timeout = min(timeout, c.MFAEnrollment.Native.MaximumDuration)
		}
		if state.securityKeyProofs, err = mfapg.NewSecurityKeyFactorVerificationSource(d.PostgreSQL, timeout); err != nil {
			_ = limiter.Close()
			return nil, invalid
		}
		if keysOnly {
			state.timeout, state.maximumAge = step.MaximumDuration, c.SecurityKeys.Disable.MaximumAge
		} else {
			// The route checks proof age before the owner; the disable's own
			// bound is the stricter of the two.
			state.maximumAge = min(state.maximumAge, c.SecurityKeys.Disable.MaximumAge)
		}
	}
	return state, nil
}

func (s *Server) mfaDisableHTTPConfig(network identityhttp.NetworkConfig, f FeatureSet) (*mfahttp.DisableConfig, error) {
	h := s.state.features.httpMFADisable
	if h == nil {
		return nil, nil
	}
	// A security-key-only route composes no TOTP owner or proof source.
	var owner, keys mfa.DisableService
	var err error
	if h.proofs != nil {
		if owner, err = f.MFADisable(); err != nil {
			return nil, err
		}
	}
	if h.securityKeyProofs != nil {
		if keys, err = f.MFASecurityKeyDisable(); err != nil {
			return nil, err
		}
	}
	if s.state.features.session == nil {
		return nil, identity.InvalidInputError{Field: "reference_http_mfa_disable"}
	}
	sessions := s.state.features.session
	c := &mfahttp.DisableConfig{Network: network, Sessions: sessions.reader, Rate: h.rate, Cookie: sessions.config.Cookie, TrustedOrigins: h.config.TrustedOrigins, PolicyRevision: h.revision, Now: h.now, MaximumDuration: h.timeout, MaximumAge: h.maximumAge}
	if h.proofs != nil {
		c.Proofs, c.Service = h.proofs, owner
	}
	if h.securityKeyProofs != nil {
		c.SecurityKeyProofs, c.SecurityKeys = h.securityKeyProofs, keys
	}
	return c, nil
}

// Format redacts policy and borrowed rate-key custody.
func (HTTPMFADisableConfiguration) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("reference.HTTPMFADisableConfiguration(redacted)"))
}

// MarshalJSON rejects implicit deployment configuration export.
func (HTTPMFADisableConfiguration) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// MarshalText rejects implicit text/map-key configuration export.
func (HTTPMFADisableConfiguration) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// LogValue exposes only a fixed redaction marker.
func (HTTPMFADisableConfiguration) LogValue() slog.Value {
	return slog.StringValue("reference.HTTPMFADisableConfiguration(redacted)")
}
