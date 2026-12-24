package reference

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"time"

	authentication "github.com/faustbrian/go-authentication/v2"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	"github.com/faustbrian/go-identity/i18n"
	i18npg "github.com/faustbrian/go-identity/i18n/postgres"
	"github.com/faustbrian/go-identity/session"
)

// HTTPLocalePreferencesConfiguration selects saved-language GET and/or PUT for
// the original password-session cookie by default. LocalePreferences can
// explicitly select OTP, identified UV passkey, MagicLink, or completed
// password/TOTP, or single-factor OAuth instead.
// LocalePreferenceReadOnly separately selects exact native custody for GET
// alone. PUT requires
// exact HTTPS origins; GET alone accepts no mutation configuration. No locale
// hint cookie is changed.
// When no other HTTP feature owns the rate.safe limiter, configure StandaloneRate.
type HTTPLocalePreferencesConfiguration struct {
	Get, Set       bool
	TrustedOrigins []identityhttp.Origin
	StandaloneRate *LocalePreferenceStandaloneRateConfiguration
}

// LocalePreferenceStandaloneRateConfiguration configures the shared rate.safe
// policy for a locale-only HTTP selection. Degraded is a borrowed synchronous,
// bounded callback for each emergency admission; it must support concurrent use.
type LocalePreferenceStandaloneRateConfiguration struct {
	Namespace            string
	EmergencyMaximumKeys int
	Degraded             func(context.Context, identityhttp.SafeRateEvent) error
}

func (HTTPLocalePreferencesConfiguration) Format(w fmt.State, _ rune) {
	_, _ = io.WriteString(w, "reference.HTTPLocalePreferencesConfiguration(redacted)")
}

func (HTTPLocalePreferencesConfiguration) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

func (HTTPLocalePreferencesConfiguration) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

type localePreferencesHTTPState struct {
	get, set, ownedRate bool
	origins             []identityhttp.Origin
	rate                *identityhttp.SafeRateLimiter
	sessions            *session.SessionService
	cookieName          string
	now                 func() time.Time
	readOnly            *localePreferenceReadOnlyState
	profile             LocalePreferenceSessionProfile
}

func (s *localePreferencesHTTPState) close() {
	if s != nil && s.ownedRate {
		_ = s.rate.Close()
	}
}

func composeLocalePreferencesHTTP(c StoreConfiguration, locales *localePreferenceState, sessions *sessionState, shared *httpRateState,
	httpSession *sessionHTTPState, mfa *mfaListHTTPState, email *emailAddressesHTTPState, passkey *passkeyHTTPState, apiKey *apiKeyHTTPState,
	readOnly *localePreferenceReadOnlyState,
) (*localePreferencesHTTPState, error) {
	selection := c.HTTPLocalePreferences
	if selection == nil {
		return nil, nil
	}
	invalid := identity.InvalidInputError{Field: "reference_http_locale_preferences"}
	if (!selection.Get && !selection.Set) || selection.Set != (len(selection.TrustedOrigins) > 0) ||
		sessions == nil || sessions.reader == nil || c.Session == nil || shared == nil || c.HTTPRate == nil {
		return nil, invalid
	}
	if locales == nil && readOnly == nil {
		return nil, invalid
	}
	if readOnly != nil && (!selection.Get || selection.Set || readOnly.sessions == nil || readOnly.reader == nil) {
		return nil, invalid
	}
	attributes, err := sessions.config.Cookie.DeletionAttributes()
	if err != nil {
		return nil, invalid
	}
	s := &localePreferencesHTTPState{
		get: selection.Get, set: selection.Set, origins: slices.Clone(selection.TrustedOrigins),
		sessions: sessions.reader, cookieName: attributes.Name, now: c.Session.Native.Execution.Clock.Now, readOnly: readOnly,
	}
	if locales != nil {
		s.profile = locales.profile
	}
	// Other selected safe routes must share the same limiter, including its
	// emergency allocation. Borrow the first owner already in the graph.
	switch {
	case httpSession != nil && httpSession.rate != nil:
		s.rate = httpSession.rate
	case mfa != nil && mfa.rate != nil:
		s.rate = mfa.rate
	case email != nil && email.rate != nil:
		s.rate = email.rate
	case passkey != nil && passkey.safe != nil:
		s.rate = passkey.safe
	case apiKey != nil && apiKey.safe != nil:
		s.rate = apiKey.safe
	}
	if s.rate != nil {
		if selection.StandaloneRate != nil {
			return nil, invalid
		}
		return s, nil
	}
	if selection.StandaloneRate == nil {
		return nil, invalid
	}
	r := selection.StandaloneRate
	s.rate, err = identityhttp.NewSafeRateLimiter(identityhttp.SafeRateConfig{
		Shared: shared.backend, Namespace: r.Namespace, Now: s.now, Degraded: r.Degraded,
		MaximumDuration: c.HTTPRate.MaximumDuration, EmergencyMaximumKeys: r.EmergencyMaximumKeys,
	})
	if err != nil {
		return nil, invalid
	}
	s.ownedRate = true
	return s, nil
}

func (s *Server) localePreferenceFeature(network identityhttp.NetworkConfig, f FeatureSet) (*identityhttp.Feature, error) {
	owner := s.state.features.httpLocalePreferences
	if owner == nil {
		return nil, nil
	}
	native := localePreferenceHTTPNative{features: f, owner: owner}
	duration := s.state.features.timeout
	ops := make([]identityhttp.OperationDescriptor, 0, 2)
	if owner.get {
		var getNative sessionhttp.LocalePreferenceGetNative = native
		if owner.readOnly != nil {
			getNative = localePreferenceReadOnlyHTTPNative{features: f, owner: owner, selected: owner.readOnly}
		}
		op, err := sessionhttp.NewLocalePreferenceGetOperation(sessionhttp.LocalePreferenceGetConfig{
			Network: network, OriginalCookieName: owner.cookieName, Native: getNative, MaximumDuration: duration,
		})
		if err != nil {
			return nil, err
		}
		ops = append(ops, op)
	}
	if owner.set {
		op, err := sessionhttp.NewLocalePreferenceSetOperation(sessionhttp.LocalePreferenceSetConfig{
			Network: network, OriginalCookieName: owner.cookieName, Native: native,
			TrustedOrigins: owner.origins, MaximumDuration: duration,
		})
		if err != nil {
			return nil, err
		}
		ops = append(ops, op)
	}
	feature, err := identityhttp.NewFeature(identityhttp.FeatureConfig{ID: "identity/i18n", Operations: ops})
	return &feature, err
}

type localePreferenceHTTPNative struct {
	features FeatureSet
	owner    *localePreferencesHTTPState
}

func (s localePreferenceHTTPNative) GetLocalePreference(ctx context.Context, facts identityhttp.NetworkFacts, in sessionhttp.LocalePreferenceGetInput) (sessionhttp.LocalePreferenceResult, error) {
	key, err := s.admit(ctx, facts, in.Bearer, "identity.i18n.get")
	if err != nil {
		return sessionhttp.LocalePreferenceResult{}, err
	}
	prefs, err := s.features.LocalePreferences(i18npg.PreferenceCredentials{Bearer: in.Bearer})
	if err != nil {
		return sessionhttp.LocalePreferenceResult{}, sessionhttp.LocalePreferenceUnavailableError{}
	}
	value, err := prefs.GetPreference(ctx, key)
	return localePreferenceHTTPResult(value, err)
}

func (s localePreferenceHTTPNative) SetLocalePreference(ctx context.Context, facts identityhttp.NetworkFacts, in sessionhttp.LocalePreferenceSetInput) (sessionhttp.LocalePreferenceResult, error) {
	key, err := s.admit(ctx, facts, in.Bearer, "identity.i18n.set")
	if err != nil {
		return sessionhttp.LocalePreferenceResult{}, err
	}
	prefs, err := s.features.LocalePreferences(i18npg.PreferenceCredentials{Bearer: in.Bearer, CSRF: in.CSRF})
	if err != nil {
		return sessionhttp.LocalePreferenceResult{}, sessionhttp.LocalePreferenceUnavailableError{}
	}
	value, err := prefs.SetPreference(ctx, i18n.PreferenceCommand{
		Key: key, ExpectedVersion: in.ExpectedVersion, Locale: in.Locale,
		ConsentNoticeVersion: in.NoticeVersion, CommandID: in.CommandID,
	})
	return localePreferenceHTTPResult(value, err)
}

func (s localePreferenceHTTPNative) admit(ctx context.Context, facts identityhttp.NetworkFacts, bearer authentication.BearerCredential, operation string) (i18n.PreferenceKey, error) {
	if !facts.Valid() || facts.Realm() != identityhttp.RealmTenant {
		return i18n.PreferenceKey{}, sessionhttp.LocalePreferenceDeniedError{}
	}
	var caller identity.UserID
	var observed session.GetResult
	var readErr error
	if token, err := session.ParseToken(bearer.Token()); err == nil {
		credential, err := session.NewCredential(session.CredentialCookie, token)
		if err != nil {
			return i18n.PreferenceKey{}, sessionhttp.LocalePreferenceDeniedError{}
		}
		observed, readErr = s.owner.sessions.Get(ctx, session.GetRequest{TenantID: facts.TenantID(), Credential: credential})
		if readErr == nil && observed.Authenticated && observed.ValidateAt(s.owner.now()) == nil {
			if authenticated, err := observed.Session.Bindings(); err == nil && authenticated.TenantID == facts.TenantID() {
				matches := true
				switch s.owner.profile {
				case LocalePreferenceSessionOTP:
					matches = authenticated.Authentication.Kind == session.AuthenticationOTP
				case LocalePreferenceSessionPasskey:
					matches = authenticated.Authentication.Kind == session.AuthenticationVerified && authenticated.Authentication.Proof.Method == "passkey" &&
						observed.Session.MFAAuthentication() == (session.MFAAuthentication{})
				case LocalePreferenceSessionMagicLink:
					matches = authenticated.Authentication.Kind == session.AuthenticationMagicLink &&
						observed.Session.MFAAuthentication() == (session.MFAAuthentication{})
				case LocalePreferenceSessionOAuth:
					matches = authenticated.Authentication.Kind == session.AuthenticationVerified && authenticated.Authentication.Proof.Method == "oauth" &&
						observed.Session.MFAAuthentication() == (session.MFAAuthentication{})
				case LocalePreferenceSessionPasswordTOTP:
					factor, err := observed.Session.MFAAuthentication().Bindings()
					matches = err == nil && factor.Method == "totp" && authenticated.Authentication.Kind == session.AuthenticationVerified &&
						authenticated.Authentication.Proof.Method == "password" && authenticated.Authentication.Proof.Purpose == session.PasswordMFAPrimaryPurpose
				}
				if matches {
					caller = authenticated.UserID
				}
			}
		}
	}
	admission, err := s.owner.rate.Admit(ctx, facts, operation, caller)
	if errors.Is(err, identityhttp.ErrRateLimited) {
		retry := admission.RetryAfter
		if remainder := retry % time.Second; remainder > 0 {
			retry = retry - remainder + time.Second
		}
		return i18n.PreferenceKey{}, sessionhttp.LocalePreferenceRateLimitedError{RetryAfter: retry}
	}
	if err != nil || !admission.Allowed || readErr != nil {
		return i18n.PreferenceKey{}, sessionhttp.LocalePreferenceUnavailableError{}
	}
	if caller == "" || observed.ValidateAt(s.owner.now()) != nil {
		return i18n.PreferenceKey{}, sessionhttp.LocalePreferenceDeniedError{}
	}
	// The first read identifies only the rate subject. The bound preference
	// owner independently rechecks the exact selected session profile and policy.
	return i18n.PreferenceKey{TenantID: facts.TenantID(), SubjectID: caller}, nil
}

func localePreferenceHTTPResult(value i18n.Preference, err error) (sessionhttp.LocalePreferenceResult, error) {
	if err == nil {
		return sessionhttp.LocalePreferenceResult{Locale: value.Locale, NoticeVersion: value.ConsentNoticeVersion, Version: value.Version}, nil
	}
	if _, unknown := errors.AsType[i18n.PreferenceOutcomeUnknownError](err); unknown {
		return sessionhttp.LocalePreferenceResult{}, sessionhttp.LocalePreferenceOutcomeUnknownError{}
	}
	switch {
	case errors.Is(err, i18n.PreferenceInputError{}):
		err = sessionhttp.LocalePreferenceInputError{}
	case errors.Is(err, i18n.PreferenceDeniedError{}):
		err = sessionhttp.LocalePreferenceDeniedError{}
	case errors.Is(err, i18n.PreferenceNotFoundError{}):
		err = sessionhttp.LocalePreferenceNotFoundError{}
	case errors.Is(err, i18n.PreferenceConflictError{}):
		err = sessionhttp.LocalePreferenceConflictError{}
	default:
		err = sessionhttp.LocalePreferenceUnavailableError{}
	}
	return sessionhttp.LocalePreferenceResult{}, err
}
