package reference

import (
	"context"
	"errors"
	"fmt"
	"io"

	auditpg "github.com/faustbrian/go-audit/postgres"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/i18n"
	i18npg "github.com/faustbrian/go-identity/i18n/postgres"
	"github.com/faustbrian/go-identity/password"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	lifecyclepg "github.com/faustbrian/go-transactional-outbox/postgres/identity"
)

// LocalePreferenceSessionProfile chooses the native session owner for saved
// preferences. A request never falls back to another authentication method.
type LocalePreferenceSessionProfile uint8

const (
	// LocalePreferenceSessionPassword preserves the default password cookie.
	LocalePreferenceSessionPassword LocalePreferenceSessionProfile = iota
	// LocalePreferenceSessionOTP selects the original email or phone OTP cookie.
	LocalePreferenceSessionOTP
	// LocalePreferenceSessionPasskey selects identified UV passkey custody with
	// the original RP and known-empty MFA authority, never completed MFA.
	LocalePreferenceSessionPasskey
	// LocalePreferenceSessionMagicLink selects the original single-factor,
	// verified-email MagicLink browser session, never completed MFA.
	LocalePreferenceSessionMagicLink
	// LocalePreferenceSessionPasswordTOTP selects a completed password/TOTP
	// browser session with the original confirmed factor and synchronizer.
	LocalePreferenceSessionPasswordTOTP
	// LocalePreferenceSessionOAuth selects the original single-factor OAuth
	// browser session and its linked provider credential, never completed MFA.
	LocalePreferenceSessionOAuth
)

// LocalePreferenceConfiguration selects translations and the current notice
// for native authenticated preferences. Catalogs define the permitted locale
// values. Fallbacks must be nonempty; its first locale is the default when the
// caller does not specify another member. Composition copies catalogs and
// fallbacks and seals the typed error registry.
type LocalePreferenceConfiguration struct {
	Registry             *i18n.ErrorRegistry
	Catalogs             []i18n.Catalog
	Fallbacks            []i18n.Locale
	CurrentNoticeVersion uint64
	SessionProfile       LocalePreferenceSessionProfile
	// Cookie optionally enables issuing and reading the separate, advisory
	// browser language hint. It grants no session or account authority.
	Cookie *LocalePreferenceCookieConfiguration
}

type localePreferenceState struct {
	store             *i18npg.PreferenceStoreFactory
	otpStore          *i18npg.PreferenceStoreFactory
	passkeyStore      *i18npg.PreferenceStoreFactory
	magicLinkStore    *i18npg.PreferenceStoreFactory
	passwordTOTPStore *i18npg.PreferenceStoreFactory
	oauthStore        *i18npg.PreferenceStoreFactory
	resolver          *i18n.DefaultResolver
	catalogs          *i18n.CatalogStore
	defaultLocale     string
	cookie            *localePreferenceCookie
	profile           LocalePreferenceSessionProfile
}

func (s *localePreferenceState) hasPasswordStore() bool {
	return s != nil && s.store != nil
}

func composeLocalePreferences(c StoreConfiguration, d ReferenceDependencies, native *sessionState, crypto *envelope.Service, passkeyAuthority sessionpg.PasskeySessionAuthority) (*localePreferenceState, error) {
	n := c.LocalePreferences
	if n == nil {
		return nil, nil
	}
	invalid := identity.InvalidInputError{Field: "reference_locale_preferences"}
	if len(n.Fallbacks) == 0 || c.Session == nil || native == nil || !native.reader.Configured() {
		return nil, invalid
	}
	e := c.Session.Native.Execution
	catalogs, err := i18n.NewCatalogStore(n.Catalogs)
	if err != nil {
		return nil, err
	}
	audit, err := auditpg.NewIdentityContributor(auditpg.Config{})
	if err != nil {
		return nil, err
	}
	outbox, err := lifecyclepg.NewContributor()
	if err != nil {
		return nil, err
	}
	supported, _ := catalogs.Locales()
	var cookie *localePreferenceCookie
	if n.Cookie != nil {
		cookie, err = newLocalePreferenceCookie(*n.Cookie, n.CurrentNoticeVersion, supported, e.Clock, crypto)
		if err != nil {
			return nil, err
		}
	}
	validation := c.Session.Native.Validation
	validation.Clock = e.Clock
	switch n.SessionProfile {
	case LocalePreferenceSessionPassword, LocalePreferenceSessionOTP, LocalePreferenceSessionPasskey, LocalePreferenceSessionMagicLink, LocalePreferenceSessionPasswordTOTP, LocalePreferenceSessionOAuth:
	default:
		return nil, invalid
	}
	var passwordStore, otpStore, passkeyStore, magicLinkStore, passwordTOTPStore *i18npg.PreferenceStoreFactory
	if c.PasswordSignin != nil {
		login := c.PasswordSignin.Native
		compatible := login.Transport == password.CookieSignin && login.Username == nil && login.Phone == nil &&
			login.Session == e.Repository && passwordSessionIssuanceMatches(*c.Session, login)
		if compatible {
			// Incumbent password-authenticated delivery callbacks use this
			// owner even when direct preference access selects OTP or passkey.
			passwordStore, err = i18npg.NewPreferenceStoreFactory(d.PostgreSQL, i18npg.PreferenceStoreConfig{
				Supported: supported, CurrentNoticeVersion: n.CurrentNoticeVersion,
				PolicyID: e.PolicyID, PolicyVersion: e.PolicyVersion, AuditRetentionVersion: e.AuditRetentionVersion,
				Authorization: e.Authorization, Clock: e.Clock, CSRFKey: login.CSRFKey, Coordinator: e.Coordinator,
				Session: sessionpg.SessionServiceConfig{Repository: e.Repository, Profile: login.Profile, Validation: validation},
				Audit:   audit, Lifecycle: outbox,
			})
			if err != nil {
				return nil, err
			}
		}
	}
	if n.SessionProfile == LocalePreferenceSessionPassword && passwordStore == nil {
		return nil, invalid
	}
	if n.SessionProfile == LocalePreferenceSessionOTP {
		if c.OTP == nil || c.OTP.Signin == nil || c.LocalePreferenceReadOnly != nil {
			return nil, invalid
		}
		admission, selectionErr := sessionAdmissionSelection(c)
		if selectionErr != nil || admission.OTP == nil {
			return nil, invalid
		}
		otpStore, err = i18npg.NewOTPPreferenceStoreFactory(d.PostgreSQL, i18npg.OTPPreferenceStoreConfig{
			Supported: supported, CurrentNoticeVersion: n.CurrentNoticeVersion,
			PolicyID: e.PolicyID, PolicyVersion: e.PolicyVersion, AuditRetentionVersion: e.AuditRetentionVersion,
			Authorization: e.Authorization, Clock: e.Clock, CSRFKey: c.OTP.Signin.CSRFKey, Coordinator: e.Coordinator,
			Session: sessionpg.OTPSessionServiceConfig{Repository: e.Repository, Profile: *admission.OTP, Validation: validation},
			Audit:   audit, Lifecycle: outbox,
		})
		if err != nil {
			return nil, err
		}
	}
	if n.SessionProfile == LocalePreferenceSessionPasskey {
		if c.Passkey == nil || c.Passkey.TOTP != nil || !c.Session.Passkey || c.LocalePreferenceReadOnly != nil ||
			passkeyAuthority == nil || !sessionIssuanceMatches(*c.Session, c.Passkey.Issuer, c.Passkey.CSRF) {
			return nil, invalid
		}
		passkeyStore, err = i18npg.NewPasskeyPreferenceStoreFactory(d.PostgreSQL, i18npg.PasskeyPreferenceStoreConfig{
			Supported: supported, CurrentNoticeVersion: n.CurrentNoticeVersion,
			PolicyID: e.PolicyID, PolicyVersion: e.PolicyVersion, AuditRetentionVersion: e.AuditRetentionVersion,
			Authorization: e.Authorization, Clock: e.Clock, CSRFKey: c.Passkey.CSRF, Coordinator: e.Coordinator,
			Session: sessionpg.PasskeySessionServiceConfig{
				Repository: e.Repository, Validation: validation, Authority: passkeyAuthority,
				Profile: sessionpg.PasskeyAdmissionConfig{
					GlobalAuthorityID: e.Profile.GlobalAuthorityID, PolicyNamespace: e.Profile.PolicyNamespace,
					Audience: e.Profile.Audience, RPNamespace: c.Passkey.RPNamespace,
				},
			},
			Audit: audit, Lifecycle: outbox,
		})
		if err != nil {
			return nil, err
		}
	}
	if n.SessionProfile == LocalePreferenceSessionMagicLink {
		magicLink := c.MagicLink
		if magicLink == nil || magicLink.Consume == nil || magicLink.TOTP != nil || magicLink.Consume.MFA != nil || c.LocalePreferenceReadOnly != nil {
			return nil, invalid
		}
		if magicLink.Request.Session.Schema != e.Repository.Schema || !sessionIssuanceMatches(*c.Session, magicLink.Consume.Issuer, magicLink.Consume.CSRF) {
			return nil, invalid
		}
		admission, selectionErr := sessionAdmissionSelection(c)
		if selectionErr != nil || admission.MagicLink == nil {
			return nil, invalid
		}
		magicLinkStore, err = i18npg.NewMagicLinkPreferenceStoreFactory(d.PostgreSQL, i18npg.MagicLinkPreferenceStoreConfig{
			Supported: supported, CurrentNoticeVersion: n.CurrentNoticeVersion,
			PolicyID: e.PolicyID, PolicyVersion: e.PolicyVersion, AuditRetentionVersion: e.AuditRetentionVersion,
			Authorization: e.Authorization, Clock: e.Clock, CSRFKey: magicLink.Consume.CSRF, Coordinator: e.Coordinator,
			Session: sessionpg.MagicLinkSessionServiceConfig{Repository: e.Repository, Profile: *admission.MagicLink, Validation: validation},
			Audit:   audit, Lifecycle: outbox,
		})
		if err != nil {
			return nil, err
		}
	}
	if n.SessionProfile == LocalePreferenceSessionPasswordTOTP {
		if c.PasswordSignin == nil || c.PasswordSignin.MFA == nil || c.LocalePreferenceReadOnly != nil {
			return nil, invalid
		}
		login := c.PasswordSignin.Native
		if login.Transport != password.CookieSignin || login.Username != nil || login.Phone != nil || login.Session != e.Repository || !passwordSessionIssuanceMatches(*c.Session, login) {
			return nil, invalid
		}
		passwordTOTPStore, err = i18npg.NewPasswordMFAPreferenceStoreFactory(d.PostgreSQL, i18npg.PasswordMFAPreferenceStoreConfig{
			Supported: supported, CurrentNoticeVersion: n.CurrentNoticeVersion,
			PolicyID: e.PolicyID, PolicyVersion: e.PolicyVersion, AuditRetentionVersion: e.AuditRetentionVersion,
			Authorization: e.Authorization, Clock: e.Clock, CSRFKey: login.CSRFKey, Coordinator: e.Coordinator,
			Session: sessionpg.SessionServiceConfig{Repository: e.Repository, Profile: login.Profile, Validation: validation},
			Audit:   audit, Lifecycle: outbox,
		})
		if err != nil {
			return nil, err
		}
	}
	var oauthStore *i18npg.PreferenceStoreFactory
	if n.SessionProfile == LocalePreferenceSessionOAuth {
		if c.SocialOAuth == nil || c.SocialOAuth.Signin == nil || c.LocalePreferenceReadOnly != nil {
			return nil, invalid
		}
		admission, selectionErr := sessionAdmissionSelection(c)
		if selectionErr != nil || admission.OAuth == nil {
			return nil, invalid
		}
		oauthStore, err = i18npg.NewOAuthPreferenceStoreFactory(d.PostgreSQL, i18npg.OAuthPreferenceStoreConfig{
			Supported: supported, CurrentNoticeVersion: n.CurrentNoticeVersion,
			PolicyID: e.PolicyID, PolicyVersion: e.PolicyVersion, AuditRetentionVersion: e.AuditRetentionVersion,
			Authorization: e.Authorization, Clock: e.Clock, CSRFKey: c.SocialOAuth.Signin.Completion.CSRF, Coordinator: e.Coordinator,
			Session: sessionpg.SessionServiceConfig{Repository: e.Repository, Profile: *admission.OAuth, Validation: validation},
			Audit:   audit, Lifecycle: outbox,
		})
		if err != nil {
			return nil, err
		}
	}
	resolver, err := i18n.NewConfiguredResolver(i18n.ResolverConfig{Registry: n.Registry, Catalogs: catalogs, Fallbacks: n.Fallbacks})
	if err != nil {
		return nil, err
	}
	return &localePreferenceState{store: passwordStore, otpStore: otpStore, passkeyStore: passkeyStore, magicLinkStore: magicLinkStore, passwordTOTPStore: passwordTOTPStore, oauthStore: oauthStore, resolver: resolver, catalogs: catalogs, defaultLocale: string(n.Fallbacks[0]), cookie: cookie, profile: n.SessionProfile}, nil
}

// LocalePreferenceService borrows a Reference graph and one request's original
// session custody. Retain it only for that request. Each operation rechecks
// primary authority; no preference or authorization is cached in the handle.
type LocalePreferenceService struct {
	state    *storeState
	selected *localePreferenceState
	store    *i18npg.PreferenceStore
}

func (LocalePreferenceService) Format(w fmt.State, _ rune) {
	_, _ = io.WriteString(w, "reference.LocalePreferenceService(redacted)")
}

func (LocalePreferenceService) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (LocalePreferenceService) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// LocalePreferences binds the selected feature to the original configured
// session cookie and optional synchronizer (required for writes). Binding does
// not authenticate; each operation checks the current session and exact subject.
func (f FeatureSet) LocalePreferences(credentials i18npg.PreferenceCredentials) (*LocalePreferenceService, error) {
	return f.bindLocalePreferences(credentials, nil)
}

func (f FeatureSet) passwordLocalePreferences(credentials i18npg.PreferenceCredentials) (*LocalePreferenceService, error) {
	profile := LocalePreferenceSessionPassword
	return f.bindLocalePreferences(credentials, &profile)
}

func (f FeatureSet) bindLocalePreferences(credentials i18npg.PreferenceCredentials, override *LocalePreferenceSessionProfile) (*LocalePreferenceService, error) {
	if f.state == nil {
		return nil, identity.UnavailableError{}
	}
	f.state.mu.Lock()
	if f.state.closed || f.state.features == nil || !f.state.features.composed || f.state.features.localePreferences == nil {
		f.state.mu.Unlock()
		return nil, identity.UnavailableError{}
	}
	selected := f.state.features.localePreferences
	f.state.mu.Unlock()
	profile := selected.profile
	if override != nil {
		profile = *override
	}
	factory := selected.store
	switch profile {
	case LocalePreferenceSessionOTP:
		factory = selected.otpStore
	case LocalePreferenceSessionPasskey:
		factory = selected.passkeyStore
	case LocalePreferenceSessionMagicLink:
		factory = selected.magicLinkStore
	case LocalePreferenceSessionPasswordTOTP:
		factory = selected.passwordTOTPStore
	case LocalePreferenceSessionOAuth:
		factory = selected.oauthStore
	}
	if factory == nil {
		return nil, identity.UnavailableError{}
	}
	bound, err := factory.ForSession(credentials)
	if err != nil {
		return nil, err
	}
	return &LocalePreferenceService{state: f.state, selected: selected, store: bound}, nil
}

// GetPreference reads the authenticated subject's saved locale, leaving
// authoritative absence distinct from a negotiated default.
func (s *LocalePreferenceService) GetPreference(ctx context.Context, key i18n.PreferenceKey) (i18n.Preference, error) {
	w, done, err := s.enter(ctx, key.TenantID)
	if err != nil {
		return i18n.Preference{}, err
	}
	defer done()
	return s.store.GetPreference(w, key)
}

// SetPreference saves an explicitly accepted preference through native
// PostgreSQL Work. Retry an uncertain outcome with the original command.
func (s *LocalePreferenceService) SetPreference(ctx context.Context, cmd i18n.PreferenceCommand) (i18n.Preference, error) {
	w, done, err := s.enter(ctx, cmd.Key.TenantID)
	if err != nil {
		return i18n.Preference{}, err
	}
	defer done()
	return s.store.SetPreference(w, cmd)
}

// Resolve renders a typed public error for the authenticated subject. The
// caller must leave Session empty; only the primary store can supply that
// locale. An absent preference permits the resolver's normal fallbacks; an
// unavailable or denied preference does not. An explicit locale still wins.
func (s *LocalePreferenceService) Resolve(ctx context.Context, key i18n.PreferenceKey, input i18n.ResolveInput) (i18n.LocalizedError, error) {
	fail := func(reason error) (i18n.LocalizedError, error) {
		return i18n.LocalizedError{}, i18n.ResolutionError{Cause: input.Error, Reason: reason}
	}
	if input.Session != "" {
		return fail(i18n.PreferenceInputError{})
	}
	w, done, err := s.enter(ctx, key.TenantID)
	if err != nil {
		return fail(err)
	}
	defer done()
	preference, err := s.store.GetPreference(w, key)
	switch {
	case err == nil:
		input.Session = preference.Locale
	case !errors.As(err, new(i18n.PreferenceNotFoundError)):
		return fail(err)
	}
	if input.Default == "" {
		input.Default = s.selected.defaultLocale
	}
	return s.selected.resolver.Resolve(w, input)
}

func (s *LocalePreferenceService) enter(ctx context.Context, tenant identity.TenantID) (context.Context, func(), error) {
	if s == nil || s.state == nil || s.selected == nil || s.store == nil || s.state.tenants[string(tenant)] == nil {
		return nil, nil, identity.UnavailableError{}
	}
	return s.state.enterFeature(ctx, true)
}

func (s StoreSet) localePreferenceMigrationCatalog(ctx context.Context, catalog []migrationHistory) ([]migrationHistory, error) {
	if f := s.state.features; f == nil || !f.retainLocalePreferenceHistory {
		return catalog, nil
	}
	history, err := (i18npg.PreferenceMigrationSource{Version: 1}).Load(ctx)
	if err != nil {
		return nil, err
	}
	return append(catalog, migrationHistory{
		namespace: "identity_i18n",
		history:   history,
		owners:    map[migrations.Version]ModuleID{1: "identity/i18n"},
		guards: []migrationGuard{
			{version: 1, schema: "identity_i18n", tables: []string{"preferences", "preference_updates"}},
		},
	}), nil
}

var _ i18n.PreferenceStore = (*LocalePreferenceService)(nil)
