package reference

import (
	"context"
	"fmt"
	"log/slog"
	"slices"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	mfahttp "github.com/faustbrian/go-identity/http/mfa"
	"github.com/faustbrian/go-identity/mfa"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	passwordpg "github.com/faustbrian/go-identity/password/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/risk"
	"github.com/faustbrian/go-identity/session"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
	webauthnpg "github.com/faustbrian/go-webauthn/postgres"
)

// SecurityKeyEnrollmentConfiguration selects native security-key
// second-factor enrollment: registration options create a pending security
// key and verify confirms it as the account's first active factor. An account
// holds at most one security key. Native.Primary, Native.Store,
// Native.Profiles and Native.Risk.Evaluation must be absent: the graph
// supplies its password verification owner, the security-key WebAuthn store,
// the shared FactorProfiles and its counted risk owner. Primary configures the
// existing signed reauthentication target for the
// identity.mfa.security-key-register-options action. CSRFKeys must match
// retained session synchronizers. HTTP, when set, selects the
// register-options route.
type SecurityKeyEnrollmentConfiguration struct {
	Native   mfapg.SecurityKeyEnrollmentConfig
	Primary  passwordpg.MFAEnablePrimaryConfig
	CSRFKeys []session.CSRFKey
	HTTP     *HTTPSecurityKeyEnrollmentConfiguration
}

// HTTPSecurityKeyEnrollmentConfiguration selects the cookie-only
// security-key registration options and verify routes. Origin is the one
// exact HTTPS origin the WebAuthn ceremony is bound to and must be one of
// Native.Protocol.RelyingParty.Origins. The options route uses the secret
// rate budget and verify the separate verification budget. Namespaces and
// keys are stable rate identity, not signing or encryption keys.
type HTTPSecurityKeyEnrollmentConfiguration struct {
	Origin              identityhttp.Origin
	RateNamespace       string
	RateKey             [32]byte
	VerifyRateNamespace string
	VerifyRateKey       [32]byte
}

// Format redacts native cryptographic and policy custody.
func (SecurityKeyEnrollmentConfiguration) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("reference.SecurityKeyEnrollmentConfiguration(redacted)"))
}

// MarshalJSON denies implicit sensitive configuration export.
func (SecurityKeyEnrollmentConfiguration) MarshalJSON() ([]byte, error) {
	return nil, risk.ErrSensitiveSerialization
}

// MarshalText denies implicit sensitive configuration export.
func (SecurityKeyEnrollmentConfiguration) MarshalText() ([]byte, error) {
	return nil, risk.ErrSensitiveSerialization
}

// LogValue emits only a fixed redacted marker.
func (SecurityKeyEnrollmentConfiguration) LogValue() slog.Value {
	return slog.StringValue("reference.SecurityKeyEnrollmentConfiguration(redacted)")
}

// Format redacts the rate key.
func (HTTPSecurityKeyEnrollmentConfiguration) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("reference.HTTPSecurityKeyEnrollmentConfiguration(redacted)"))
}

// MarshalJSON denies implicit configuration export.
func (HTTPSecurityKeyEnrollmentConfiguration) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// MarshalText denies implicit configuration export.
func (HTTPSecurityKeyEnrollmentConfiguration) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// LogValue emits only a fixed redacted marker.
func (HTTPSecurityKeyEnrollmentConfiguration) LogValue() slog.Value {
	return slog.StringValue("reference.HTTPSecurityKeyEnrollmentConfiguration(redacted)")
}

type securityKeyEnrollmentState struct {
	service *mfapg.SecurityKeyEnrollmentService
	http    *securityKeyEnrollmentHTTPState
}

type securityKeyEnrollmentHTTPState struct {
	origin   identityhttp.Origin
	rate     *identityhttp.KeyedSecretRateLimiter
	verify   *identityhttp.ChallengeVerificationRateLimiter
	lifetime time.Duration
	revision authorization.Revision
	now      func() time.Time
	timeout  time.Duration
}

// selectsSecurityKeyEnrollment reports whether the graph composes native
// security-key enrollment, which needs the security-key password purpose.
func (c StoreConfiguration) selectsSecurityKeyEnrollment() bool {
	return c.SecurityKeys != nil && c.SecurityKeys.Enrollment != nil
}

func composeSecurityKeyEnrollment(c StoreConfiguration, d ReferenceDependencies, verification *passwordVerificationState, evaluation risk.Evaluator, rate *httpRateState) (*securityKeyEnrollmentState, error) {
	if !c.selectsSecurityKeyEnrollment() {
		return nil, nil
	}
	invalid := identity.InvalidInputError{Field: "reference_security_key_enrollment"}
	p, o := c.SecurityKeys.Enrollment, c.OTP
	keys, ok := d.EnvelopeKeys.(*keyring.Provider)
	if !ok || keys == nil || d.PostgreSQL == nil || c.PasswordVerification == nil || verification == nil || verification.native == nil || o == nil {
		return nil, invalid
	}
	n := p.Native
	if n.Primary != nil || n.Store != nil || n.Profiles != (mfapg.FactorProfiles{}) || n.Risk.Evaluation != (risk.Evaluator{}) || n.MaximumDuration > o.Timeout || n.Counters.Schema != c.Velocity.Schema || n.Counters.CommandCounters == nil || n.Counters.CommandCounters.Policy != c.Velocity.Native.Policy || n.RequestKeys.Policy.PolicyVersion != o.RequestKeys.Policy.PolicyVersion || !sameServerAuthorization(n.RequestKeys.Policy.Authorization, o.RequestKeys.Policy.Authorization) {
		return nil, invalid
	}
	for _, policy := range []*kernel.CommandQueryPolicy{n.Coordinator.QueryPolicy, n.Coordinator.AdmissionPolicy} {
		if policy == nil || policy.PolicyVersion != o.RequestKeys.Policy.PolicyVersion || !sameServerAuthorization(policy.Authorization, o.RequestKeys.Policy.Authorization) {
			return nil, invalid
		}
	}
	primary, err := passwordpg.NewSecurityKeyEnrollmentPrimarySource(verification.native, p.Primary, p.CSRFKeys)
	if err != nil {
		return nil, invalid
	}
	store, err := webauthnpg.New(d.PostgreSQL, webauthnpg.Config{Coordinator: n.Coordinator, PolicyID: c.SecurityKeys.PolicyID, PolicyVersion: c.SecurityKeys.PolicyVersion})
	if err != nil {
		return nil, invalid
	}
	n.Primary, n.Store, n.Profiles, n.Risk.Evaluation = primary, store, c.factorProfiles(), evaluation
	service, err := mfapg.NewSecurityKeyEnrollmentService(d.PostgreSQL, n, keys)
	if err != nil {
		return nil, invalid
	}
	state := &securityKeyEnrollmentState{service: service}
	if h := p.HTTP; h != nil {
		if c.Session == nil || c.Session.Native.Execution.Clock == nil || c.HTTPRate == nil || rate == nil || !slices.Contains(n.Protocol.RelyingParty.Origins, string(h.Origin)) {
			return nil, invalid
		}
		limiter, err := identityhttp.NewKeyedSecretRateLimiter(identityhttp.KeyedSecretRateConfig{Shared: rate.backend, Namespace: h.RateNamespace, Key: h.RateKey, Now: c.Session.Native.Execution.Clock.Now, MaximumDuration: c.HTTPRate.MaximumDuration})
		if err != nil {
			return nil, invalid
		}
		verify, err := identityhttp.NewChallengeVerificationRateLimiter(identityhttp.ChallengeVerificationRateConfig{Shared: rate.backend, Namespace: h.VerifyRateNamespace, Key: h.VerifyRateKey, Now: c.Session.Native.Execution.Clock.Now, MaximumDuration: c.HTTPRate.MaximumDuration})
		if err != nil {
			//glippy:ignore discarded-error -- Close fails only for a nil or unconfigured limiter; this one was just built.
			limiter.Close()
			return nil, invalid
		}
		state.http = &securityKeyEnrollmentHTTPState{origin: h.Origin, rate: limiter, verify: verify, lifetime: n.TTL, revision: authorization.Revision(o.RequestKeys.Policy.PolicyVersion), now: c.Session.Native.Execution.Clock.Now, timeout: n.MaximumDuration}
	}
	return state, nil
}

func (s *securityKeyEnrollmentState) close() {
	if s != nil && s.http != nil {
		//glippy:ignore discarded-error -- Close fails only for a nil or unconfigured limiter, which composition never builds.
		s.http.rate.Close()
		//glippy:ignore discarded-error -- Close fails only for a nil or unconfigured limiter, which composition never builds.
		s.http.verify.Close()
	}
}

// MFASecurityKeyEnrollment returns the selected native security-key
// second-factor enrollment workflow. It exposes no route and grants no
// active factor authority by itself. Calls require initialized graph custody
// and an allowed tenant; retained handles deny after Close.
func (f FeatureSet) MFASecurityKeyEnrollment() (mfa.SecurityKeyEnrollmentService, error) {
	s := f.state
	if s == nil {
		return nil, identity.InvalidInputError{Field: "reference_security_key_enrollment"}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.features == nil || !s.features.composed || s.features.securityKeyEnrollment == nil {
		return nil, identity.UnavailableError{}
	}
	return composedSecurityKeyEnrollment{state: s}, nil
}

type composedSecurityKeyEnrollment struct{ state *storeState }

func (f composedSecurityKeyEnrollment) BeginEnrollment(ctx context.Context, r mfa.SecurityKeyOptionsRequest) (mfa.SecurityKeyOptionsResult, error) {
	w, done, err := composedPasswordReset(f).enter(ctx, r.TenantID)
	if err != nil {
		return mfa.SecurityKeyOptionsResult{}, err
	}
	defer done()
	return f.state.features.securityKeyEnrollment.service.BeginEnrollment(w, r)
}

func (f composedSecurityKeyEnrollment) VerifyEnrollment(ctx context.Context, r mfa.SecurityKeyVerifyRequest) (mfa.SecurityKeyVerifyResult, error) {
	w, done, err := composedPasswordReset(f).enter(ctx, r.TenantID)
	if err != nil {
		return mfa.SecurityKeyVerifyResult{}, err
	}
	defer done()
	return f.state.features.securityKeyEnrollment.service.VerifyEnrollment(w, r)
}

var _ mfa.SecurityKeyEnrollmentService = composedSecurityKeyEnrollment{}

func (s *Server) mfaSecurityKeyOptionsHTTPConfig(network identityhttp.NetworkConfig, f FeatureSet) (*mfahttp.SecurityKeyOptionsConfig, error) {
	state := s.state.features
	if state.securityKeyEnrollment == nil || state.securityKeyEnrollment.http == nil {
		return nil, nil
	}
	if state.session == nil || state.passwordVerification == nil || state.passwordVerification.proofs == nil {
		return nil, identity.InvalidInputError{Field: "reference_http_security_key_enrollment"}
	}
	owner, err := f.MFASecurityKeyEnrollment()
	if err != nil {
		return nil, err
	}
	h := state.securityKeyEnrollment.http
	return &mfahttp.SecurityKeyOptionsConfig{Network: network, Sessions: state.session.reader, Proofs: state.passwordVerification.proofs, Enrollment: owner, Rate: h.rate, Cookie: state.session.config.Cookie, Origin: h.origin, PolicyRevision: h.revision, Now: h.now, MaximumDuration: h.timeout}, nil
}

func (s *Server) mfaSecurityKeyVerifyHTTPConfig(network identityhttp.NetworkConfig, f FeatureSet) (*mfahttp.SecurityKeyVerifyConfig, error) {
	state := s.state.features
	if state.securityKeyEnrollment == nil || state.securityKeyEnrollment.http == nil {
		return nil, nil
	}
	if state.session == nil {
		return nil, identity.InvalidInputError{Field: "reference_http_security_key_enrollment"}
	}
	owner, err := f.MFASecurityKeyEnrollment()
	if err != nil {
		return nil, err
	}
	h := state.securityKeyEnrollment.http
	return &mfahttp.SecurityKeyVerifyConfig{Network: network, Sessions: state.session.reader, Enrollment: owner, Rate: h.verify, Cookie: state.session.config.Cookie, Origin: h.origin, ChallengeLifetime: h.lifetime, PolicyRevision: h.revision, Now: h.now, MaximumDuration: h.timeout}, nil
}
