package reference

import (
	"fmt"

	"github.com/faustbrian/go-authorization/v3"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	organizationhttp "github.com/faustbrian/go-identity/http/organization"
	"github.com/faustbrian/go-identity/password"
	passwordpg "github.com/faustbrian/go-identity/password/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	riskpg "github.com/faustbrian/go-identity/risk/postgres"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
)

// AdminPasswordSetConfiguration selects the genuine fresh password/TOTP actor,
// existing password credential owner and revoke-all session effect in the same
// Work. Screening requires native HIBP for this operation. Now must be absent:
// the graph binds its clock. Counters and original correlation are retained
// explicit policies, not caller authority. ConfigurationID binds callback
// semantics across restarts. HTTP is independently opt-in; its policy must
// match the native owner. Force-change enforcement is not selected.
type AdminPasswordSetConfiguration struct {
	PolicyID, ConfigurationID string
	Screening                 password.HashPreparationConfig
	Counters                  riskpg.Config
	RequestKeys               kernel.RequestKeyConfig
	IntentKey                 [32]byte
	ActiveEnvelopeKeyID       string
	MaximumSessions           uint32
	HTTP                      *HTTPAdminPasswordSetConfiguration
}

// HTTPAdminPasswordSetConfiguration selects the exact administrative route
// using the common administrative quota, never the secret-rate budget. Leave
// quota identity empty when another selected feature already owns that budget.
type HTTPAdminPasswordSetConfiguration HTTPAdminSessionRevokeConfiguration

type adminPasswordSetState struct {
	keyed    *passwordpg.KeyedAdminPasswordSetService
	sessions *session.SessionService
	revision uint64
	now      session.IssuerClock
	cookie   session.CookiePolicy
	schema   string
	http     *adminSessionRevokeTransport
}

func validateAdminPasswordSetSelection(c StoreConfiguration) error {
	p := c.AdminPasswordSet
	if p == nil {
		return nil
	}
	invalid := identity.InvalidInputError{Field: "reference_admin_password_set"}
	if c.OTP == nil || c.Delivery == nil || c.Session == nil || c.PasswordSignup == nil || c.PasswordSignin == nil || c.PasswordSignin.TOTP == nil || c.PasswordSignin.PreAuth == nil || c.PasswordSignin.Native.Transport != password.CookieSignin || c.ProviderDiscovery != nil || c.OAuthWorkload != nil || c.Passkey != nil && c.Passkey.Standalone != nil || p.Screening.Now != nil || p.Counters.CommandCounters == nil || p.Screening.Timeout > c.OTP.Timeout {
		return invalid
	}
	if p.HTTP != nil {
		h := HTTPAdminSessionRevokeConfiguration(*p.HTTP)
		if h.PolicyID != p.PolicyID || h.PolicyRevision != authorization.Revision(p.RequestKeys.Policy.PolicyVersion) {
			return invalid
		}
		return validateAdminSessionMutation(c, h, "reference_http_admin_password_set")
	}
	return nil
}

func composeAdminPasswordSet(c StoreConfiguration, d ReferenceDependencies, rate *httpRateState, candidates []*organizationhttp.AdminRateLimiter) (*adminPasswordSetState, error) {
	if err := validateAdminPasswordSetSelection(c); err != nil {
		return nil, err
	}
	p := c.AdminPasswordSet
	if p == nil {
		return nil, nil
	}
	keys, ok := d.EnvelopeKeys.(*keyring.Provider)
	if !ok || keys == nil || d.PostgreSQL == nil {
		return nil, identity.InvalidInputError{Field: "reference_admin_password_set"}
	}
	login := c.PasswordSignin.Native
	login.Coordinator.EraseAbortedPasswordPreparations = c.eraseAbortedPasswordPreparations()
	login.Coordinator.EraseExpiredRequestInputs = c.eraseExpiredRequestInputs()
	validation := c.Session.Native.Validation
	clock := c.Session.Native.Execution.Clock
	validation.Clock = clock
	source := sessionpg.SessionServiceConfig{Repository: login.Session, Profile: login.Profile, Validation: validation}
	sessions, err := sessionpg.NewMFAPasswordSessionService(d.PostgreSQL, source)
	if err != nil {
		return nil, err
	}
	counters, err := riskpg.NewRepository(p.Counters)
	if err != nil {
		return nil, err
	}
	screening := p.Screening
	screening.Now = clock.Now
	verifier := login.Verifier
	verifier.Now = clock.Now
	native, err := passwordpg.NewAdminPasswordSetService(d.PostgreSQL, passwordpg.AdminPasswordSetConfig{
		Repository: login.Repository, Coordinator: login.Coordinator, Session: source, CSRF: login.CSRFKey, Screening: screening, Verifier: verifier, Counters: counters,
		PolicyID: p.PolicyID, Origin: c.PasswordSignin.PreAuth.Origin, RevokeAllSessions: true, MaximumSessions: p.MaximumSessions,
	})
	if err != nil {
		return nil, err
	}
	keyedConfig, err := passwordpg.NewKeyedAdminPasswordSetConfig(p.RequestKeys, p.IntentKey, p.ActiveEnvelopeKeyID, p.ConfigurationID)
	if err != nil {
		return nil, err
	}
	keyed, err := passwordpg.NewKeyedAdminPasswordSetService(native, keyedConfig, keys)
	if err != nil {
		return nil, err
	}
	state := &adminPasswordSetState{keyed: keyed, sessions: sessions, revision: p.RequestKeys.Policy.PolicyVersion, now: clock, cookie: login.Issuance.Cookie, schema: login.Session.Schema}
	if p.HTTP != nil {
		h := p.HTTP
		//glippy:ignore resource-not-closed -- a borrowed limiter is not ours to close; an owned one is closed on error and otherwise transferred to state.http.
		admin, owns, err := selectReferenceAdminRate(organizationhttp.AdminRateConfig{Shared: rate.backend, Namespace: h.AdminNamespace, Key: h.AdminKey, Denied: h.Denied, Now: clock.Now, MaximumDuration: c.HTTPRate.MaximumDuration}, candidates)
		if err != nil {
			return nil, err
		}
		cookie, err := state.cookie.DeletionAttributes()
		if err != nil {
			if owns {
				_ = admin.Close() // Close only marks the limiter closed and always returns nil.
			}
			return nil, err
		}
		state.http = &adminSessionRevokeTransport{admin: admin, ownsAdmin: owns, cookie: cookie.Name, schema: state.schema, origin: identityhttp.Origin(c.PasswordSignin.PreAuth.Origin), maximum: h.MaximumDuration}
	}
	return state, nil
}

func (s *adminPasswordSetState) close() {
	if s != nil && s.http != nil {
		s.http.close()
	}
}

func (AdminPasswordSetConfiguration) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("reference.AdminPasswordSetConfiguration(redacted)"))
}
func (AdminPasswordSetConfiguration) MarshalJSON() ([]byte, error) {
	return nil, password.ErrSensitiveSerialization
}
func (AdminPasswordSetConfiguration) MarshalText() ([]byte, error) {
	return nil, password.ErrSensitiveSerialization
}
func (HTTPAdminPasswordSetConfiguration) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("reference.HTTPAdminPasswordSetConfiguration(redacted)"))
}
func (HTTPAdminPasswordSetConfiguration) MarshalJSON() ([]byte, error) {
	return nil, password.ErrSensitiveSerialization
}
func (HTTPAdminPasswordSetConfiguration) MarshalText() ([]byte, error) {
	return nil, password.ErrSensitiveSerialization
}
