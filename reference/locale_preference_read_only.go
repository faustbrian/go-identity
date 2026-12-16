package reference

import (
	"context"
	"errors"
	"time"

	authentication "github.com/faustbrian/go-authentication/v2"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	"github.com/faustbrian/go-identity/i18n"
	i18npg "github.com/faustbrian/go-identity/i18n/postgres"
	"github.com/faustbrian/go-identity/password"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
)

// LocalePreferenceReadProfile selects exactly one current native cookie-session
// authority for saved-language GET. Zero has no default, and denial never tries
// another profile. This selection grants neither preference writes nor signin.
type LocalePreferenceReadProfile uint8

const (
	// LocalePreferenceReadOTP selects genuine single-factor email/phone OTP.
	LocalePreferenceReadOTP LocalePreferenceReadProfile = iota + 1
	// LocalePreferenceReadPasskey selects identified UV passkey authentication
	// with its original trusted RP and known-empty MFA authority.
	LocalePreferenceReadPasskey
	// LocalePreferenceReadMagicLink selects single-factor magic-link
	// authentication with its original verified-email grant authority.
	LocalePreferenceReadMagicLink
	// LocalePreferenceReadTrustedDevice selects the original password session
	// issued by the configured native trusted-device-use workflow.
	LocalePreferenceReadTrustedDevice
)

// LocalePreferenceReadOnlyConfiguration opts the existing saved-language GET
// into one explicitly selected native session profile. The matching issuer and
// session graph must already be selected in the retained delivery graph; standalone
// passkey and OAuth-only graphs are not supported. HTTPLocalePreferences must select GET
// alone: this profile does not select PUT, change the password writer, issue a
// language cookie, or turn absence into a negotiated or persisted default.
type LocalePreferenceReadOnlyConfiguration struct {
	Profile LocalePreferenceReadProfile
}

type localePreferenceReadOnlyState struct {
	sessions interface {
		Get(context.Context, session.GetRequest) (session.GetResult, error)
	}
	reader interface {
		Read(context.Context, authentication.BearerCredential, i18n.PreferenceKey) (i18n.Preference, error)
	}
	now     func() time.Time
	maximum time.Duration
}

func composeLocalePreferenceReadOnly(c StoreConfiguration, d ReferenceDependencies, selected *LocalePreferenceReadOnlyConfiguration, sessions *sessionState, passkeyAuthority sessionpg.PasskeySessionAuthority) (*localePreferenceReadOnlyState, error) {
	if selected == nil {
		return nil, nil
	}
	invalid := identity.InvalidInputError{Field: "reference_locale_preference_read_only"}
	if c.Session == nil || sessions == nil || !sessions.reader.Configured() || c.HTTPLocalePreferences == nil ||
		!c.HTTPLocalePreferences.Get || c.HTTPLocalePreferences.Set || len(c.HTTPLocalePreferences.TrustedOrigins) != 0 {
		return nil, invalid
	}
	native := c.Session.Native
	execution := native.Execution
	if _, err := native.Cookie.DeletionAttributes(); err != nil {
		return nil, invalid
	}
	validation := native.Validation
	validation.Clock = execution.Clock
	state := &localePreferenceReadOnlyState{now: execution.Clock.Now, maximum: native.MaximumDuration}
	var err error
	switch selected.Profile {
	case LocalePreferenceReadOTP:
		admission, selectionErr := sessionAdmissionSelection(c)
		if selectionErr != nil || admission.OTP == nil {
			return nil, invalid
		}
		profile := sessionpg.OTPSessionServiceConfig{Repository: execution.Repository, Profile: *admission.OTP, Validation: validation}
		state.sessions, err = sessionpg.NewOTPSessionService(d.PostgreSQL, profile)
		if err == nil {
			state.reader, err = i18npg.NewOTPPreferenceReader(d.PostgreSQL, i18npg.OTPPreferenceReaderConfig{
				Session: profile, Authorization: execution.Authorization, Clock: execution.Clock,
				PolicyVersion: execution.PolicyVersion, MaximumDuration: native.MaximumDuration,
			})
		}
	case LocalePreferenceReadPasskey:
		if c.Passkey == nil || c.Passkey.TOTP != nil || !c.Session.Passkey || !sessionIssuanceMatches(*c.Session, c.Passkey.Issuer, c.Passkey.CSRF) {
			return nil, invalid
		}
		profile := sessionpg.PasskeySessionServiceConfig{
			Repository: execution.Repository, Validation: validation, Authority: passkeyAuthority,
			Profile: sessionpg.PasskeyAdmissionConfig{
				GlobalAuthorityID: execution.Profile.GlobalAuthorityID, PolicyNamespace: execution.Profile.PolicyNamespace,
				Audience: execution.Profile.Audience, RPNamespace: c.Passkey.RPNamespace,
			},
		}
		state.sessions, err = sessionpg.NewPasskeySessionService(d.PostgreSQL, profile)
		if err == nil {
			state.reader, err = i18npg.NewPasskeyPreferenceReader(d.PostgreSQL, i18npg.PasskeyPreferenceReaderConfig{
				Session: profile, Authorization: execution.Authorization, Clock: execution.Clock,
				PolicyVersion: execution.PolicyVersion, MaximumDuration: native.MaximumDuration,
			})
		}
	case LocalePreferenceReadMagicLink:
		if c.MagicLink == nil || c.MagicLink.Consume == nil || c.MagicLink.TOTP != nil {
			return nil, invalid
		}
		admission, selectionErr := sessionAdmissionSelection(c)
		if selectionErr != nil || admission.MagicLink == nil {
			return nil, invalid
		}
		profile := sessionpg.MagicLinkSessionServiceConfig{Repository: execution.Repository, Profile: *admission.MagicLink, Validation: validation}
		state.sessions, err = sessionpg.NewMagicLinkSessionService(d.PostgreSQL, profile)
		if err == nil {
			state.reader, err = i18npg.NewMagicLinkPreferenceReader(d.PostgreSQL, i18npg.MagicLinkPreferenceReaderConfig{
				Session: profile, Authorization: execution.Authorization, Clock: execution.Clock,
				PolicyVersion: execution.PolicyVersion, MaximumDuration: native.MaximumDuration,
			})
		}
	case LocalePreferenceReadTrustedDevice:
		signin := c.PasswordSignin
		if signin == nil || signin.TrustedDeviceUse == nil || signin.TOTP == nil || signin.MFA == nil ||
			signin.Native.Transport != password.CookieSignin {
			return nil, invalid
		}
		admission, selectionErr := sessionAdmissionSelection(c)
		if selectionErr != nil || admission.Verified == nil {
			return nil, invalid
		}
		profile := sessionpg.SessionServiceConfig{Repository: execution.Repository, Profile: *admission.Verified, Validation: validation}
		state.sessions, err = sessionpg.NewSelectedSessionService(d.PostgreSQL, sessionpg.SelectedSessionServiceConfig{
			Repository: profile.Repository, Validation: profile.Validation,
			Admission: sessionpg.SelectedSessionAdmissionConfig{TrustedDevicePassword: admission.Verified},
		})
		if err == nil {
			state.reader, err = i18npg.NewTrustedDevicePreferenceReader(d.PostgreSQL, i18npg.TrustedDevicePreferenceReaderConfig{
				Session: profile, Authorization: execution.Authorization, Clock: execution.Clock,
				PolicyVersion: execution.PolicyVersion, MaximumDuration: native.MaximumDuration,
			})
		}
	default:
		return nil, invalid
	}
	if err != nil {
		return nil, invalid
	}
	return state, nil
}

type localePreferenceReadOnlyHTTPNative struct {
	features FeatureSet
	owner    *localePreferencesHTTPState
	selected *localePreferenceReadOnlyState
}

func (s localePreferenceReadOnlyHTTPNative) GetLocalePreference(ctx context.Context, facts identityhttp.NetworkFacts, in sessionhttp.LocalePreferenceGetInput) (sessionhttp.LocalePreferenceResult, error) {
	if !facts.Valid() || facts.Realm() != identityhttp.RealmTenant {
		return sessionhttp.LocalePreferenceResult{}, sessionhttp.LocalePreferenceDeniedError{}
	}
	if s.selected == nil || s.selected.sessions == nil || s.selected.reader == nil || s.owner == nil || s.owner.rate == nil {
		return sessionhttp.LocalePreferenceResult{}, sessionhttp.LocalePreferenceUnavailableError{}
	}
	w, done, err := (composedPasswordReset{state: s.features.state}).enter(ctx, facts.TenantID())
	if err != nil {
		return sessionhttp.LocalePreferenceResult{}, sessionhttp.LocalePreferenceUnavailableError{}
	}
	defer done()
	bounded, cancel := context.WithTimeout(w, s.selected.maximum)
	defer cancel()

	var caller identity.UserID
	var observed session.GetResult
	var readErr error
	if token, parseErr := session.ParseToken(in.Bearer.Token()); parseErr == nil {
		credential, credentialErr := session.NewCredential(session.CredentialCookie, token)
		if credentialErr == nil {
			observed, readErr = s.selected.sessions.Get(bounded, session.GetRequest{TenantID: facts.TenantID(), Credential: credential})
			if readErr == nil && observed.ValidateAt(s.selected.now()) == nil {
				if binding, bindingErr := observed.Session.Bindings(); bindingErr == nil && binding.TenantID == facts.TenantID() {
					caller = binding.UserID
				}
			}
		}
	}
	admission, err := s.owner.rate.Admit(bounded, facts, "identity.i18n.get", caller)
	if errors.Is(err, identityhttp.ErrRateLimited) {
		retry := admission.RetryAfter
		if remainder := retry % time.Second; remainder > 0 {
			retry = retry - remainder + time.Second
		}
		return sessionhttp.LocalePreferenceResult{}, sessionhttp.LocalePreferenceRateLimitedError{RetryAfter: retry}
	}
	if err != nil || !admission.Allowed || readErr != nil || bounded.Err() != nil {
		return sessionhttp.LocalePreferenceResult{}, sessionhttp.LocalePreferenceUnavailableError{}
	}
	if caller == "" || observed.ValidateAt(s.selected.now()) != nil {
		return sessionhttp.LocalePreferenceResult{}, sessionhttp.LocalePreferenceDeniedError{}
	}

	// The native reader independently rechecks exact profile, subject and policy.
	// Its newer observation cannot extend this request's original admission.
	value, err := s.selected.reader.Read(bounded, in.Bearer, i18n.PreferenceKey{TenantID: facts.TenantID(), SubjectID: caller})
	if bounded.Err() != nil {
		return sessionhttp.LocalePreferenceResult{}, sessionhttp.LocalePreferenceUnavailableError{}
	}
	if observed.ValidateAt(s.selected.now()) != nil {
		return sessionhttp.LocalePreferenceResult{}, sessionhttp.LocalePreferenceDeniedError{}
	}
	return localePreferenceHTTPResult(value, err)
}

var _ sessionhttp.LocalePreferenceGetNative = localePreferenceReadOnlyHTTPNative{}
