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

// HTTPMFAFactorUpdateConfiguration independently selects cookie-only native
// TOTP management. Native management/session/original evidence and the shared strict
// rate backend are required, not enrollment, login or regeneration HTTP routes.
// Origins are exact native origins; namespace/key preserve shared quota identity.
type HTTPMFAFactorUpdateConfiguration struct {
	TrustedOrigins []identityhttp.Origin
	RateNamespace  string
	RateKey        [32]byte
	// Actions are the TOTP owner's. Empty selects rename only. Explicit Remove
	// requires the selected native email-recovery owner; Replace requires
	// native pending replacement and its URI/confirmation owners. Duplicates
	// and unknown actions deny.
	Actions []mfa.FactorUpdateAction
	// SecurityKeyRemoval routes security-key step-up proofs on this route to
	// the selected SecurityKeys.Removal owner, as Remove only, advertised
	// apart from Actions. Without MFAEnrollment.FactorManagement the route is
	// security-key only: Actions must be empty and TrustedOrigins must be
	// among the security-key relying party's origins. The route has one proof-age
	// bound, so beside TOTP management it is the stricter of
	// FactorManagement.MaximumAge and Removal.MaximumAge, for TOTP proofs too.
	SecurityKeyRemoval bool
}

type mfaFactorUpdateHTTPState struct {
	config               HTTPMFAFactorUpdateConfiguration
	proofs               auth.ReauthenticationSource
	securityKeyProofs    auth.ReauthenticationSource
	rate                 *identityhttp.KeyedSecretRateLimiter
	now                  func() time.Time
	revision             authorization.Revision
	timeout, maximumAge  time.Duration
	replacementCodeCount uint32
}

func composeMFAFactorUpdateHTTP(c StoreConfiguration, d ReferenceDependencies, owner *mfaEnrollmentState, keys *mfapg.SecurityKeyFactorUpdateService, rate *httpRateState) (*mfaFactorUpdateHTTPState, error) {
	if c.HTTPMFAFactorUpdate == nil {
		return nil, nil
	}
	invalid := identity.InvalidInputError{Field: "reference_http_mfa_factor_update"}
	h := *c.HTTPMFAFactorUpdate
	if owner == nil {
		owner = &mfaEnrollmentState{}
	}
	// Without the TOTP management owner the route is security-key only and
	// serves exactly Remove.
	keysOnly := h.SecurityKeyRemoval && owner.manage == nil
	if !keysOnly && (owner.manage == nil || owner.stepup == nil || c.MFAEnrollment == nil || c.MFAEnrollment.FactorManagement == nil || c.MFAEnrollment.ActiveStepUp == nil) {
		return nil, invalid
	}
	if c.Session == nil || c.Session.Native.Execution.Clock == nil || c.HTTPRate == nil || rate == nil || c.OTP == nil || d.PostgreSQL == nil {
		return nil, invalid
	}
	if len(h.Actions) > 3 || h.SecurityKeyRemoval && (keys == nil || c.SecurityKeys == nil || c.SecurityKeys.StepUp == nil || c.SecurityKeys.Removal == nil) {
		return nil, invalid
	}
	if keysOnly && len(h.Actions) != 0 {
		return nil, invalid
	}
	h.Actions = slices.Clone(h.Actions)
	if !keysOnly {
		for i, action := range h.Actions {
			if action != mfa.Rename && action != mfa.Remove && action != mfa.Replace || slices.Contains(h.Actions[:i], action) || action == mfa.Remove && !owner.manage.RemovalConfigured() || action == mfa.Replace && (!owner.manage.ReplacementConfigured() || owner.uri == nil || owner.confirm == nil || c.MFAEnrollment.FactorManagement.Replacement == nil) {
				return nil, invalid
			}
		}
	}
	if len(h.TrustedOrigins) == 0 || len(h.TrustedOrigins) > 16 {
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
	state := &mfaFactorUpdateHTTPState{config: h, rate: limiter, now: now, revision: authorization.Revision(c.OTP.RequestKeys.Policy.PolicyVersion)}
	if !keysOnly {
		if state.proofs, err = mfapg.NewFactorVerificationSource(d.PostgreSQL, c.MFAEnrollment.Native.MaximumDuration); err != nil {
			return nil, invalid
		}
		state.timeout, state.maximumAge = c.MFAEnrollment.Native.MaximumDuration, c.MFAEnrollment.FactorManagement.MaximumAge
		if slices.Contains(h.Actions, mfa.Replace) {
			state.replacementCodeCount = c.MFAEnrollment.FactorManagement.Replacement.RecoveryCodes
		}
	}
	if h.SecurityKeyRemoval {
		step := c.SecurityKeys.StepUp.Native
		timeout := step.MaximumDuration
		if !keysOnly {
			timeout = min(timeout, c.MFAEnrollment.Native.MaximumDuration)
		}
		if state.securityKeyProofs, err = mfapg.NewSecurityKeyFactorVerificationSource(d.PostgreSQL, timeout); err != nil {
			return nil, invalid
		}
		if keysOnly {
			state.timeout, state.maximumAge = step.MaximumDuration, c.SecurityKeys.Removal.MaximumAge
		} else {
			// The route checks proof age before the owner; the removal's own
			// bound is the stricter of the two.
			state.maximumAge = min(state.maximumAge, c.SecurityKeys.Removal.MaximumAge)
		}
	}
	return state, nil
}

func (s *Server) mfaFactorUpdateHTTPConfig(network identityhttp.NetworkConfig, f FeatureSet) (*mfahttp.FactorUpdateConfig, error) {
	h := s.state.features.httpMFAFactorUpdate
	if h == nil {
		return nil, nil
	}
	// A security-key-only route composes no TOTP owner or proof source.
	var owner mfa.FactorManagementService
	if h.proofs != nil {
		var err error
		if owner, err = f.MFAFactorManagement(); err != nil {
			return nil, err
		}
	}
	if s.state.features.session == nil {
		return nil, identity.InvalidInputError{Field: "reference_http_mfa_factor_update"}
	}
	sessions := s.state.features.session
	config := &mfahttp.FactorUpdateConfig{Network: network, Sessions: sessions.reader, Service: owner, Rate: h.rate, Cookie: sessions.config.Cookie, TrustedOrigins: h.config.TrustedOrigins, PolicyRevision: h.revision, Now: h.now, MaximumDuration: h.timeout, MaximumAge: h.maximumAge, Actions: h.config.Actions, ReplacementCodeCount: h.replacementCodeCount}
	if h.proofs != nil {
		config.Proofs = h.proofs
	}
	if h.config.SecurityKeyRemoval {
		keys, err := f.MFASecurityKeyFactorManagement()
		if err != nil {
			return nil, err
		}
		config.SecurityKeys, config.SecurityKeyProofs = keys, h.securityKeyProofs
	}
	return config, nil
}

// Format redacts borrowed rate keys and deployment policy.
func (HTTPMFAFactorUpdateConfiguration) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("reference.HTTPMFAFactorUpdateConfiguration(redacted)"))
}

// MarshalJSON rejects implicit configuration export.
func (HTTPMFAFactorUpdateConfiguration) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// MarshalText rejects implicit configuration export.
func (HTTPMFAFactorUpdateConfiguration) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// LogValue emits only a fixed redaction marker.
func (HTTPMFAFactorUpdateConfiguration) LogValue() slog.Value {
	return slog.StringValue("reference.HTTPMFAFactorUpdateConfiguration(redacted)")
}
