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
	// Cookie optionally enables issuing and reading the separate, advisory
	// browser language hint. It grants no session or account authority.
	Cookie *LocalePreferenceCookieConfiguration
}

type localePreferenceState struct {
	store         *i18npg.PreferenceStoreFactory
	resolver      *i18n.DefaultResolver
	defaultLocale string
	cookie        *localePreferenceCookie
}

func composeLocalePreferences(c StoreConfiguration, d ReferenceDependencies, native *sessionState, crypto *envelope.Service) (*localePreferenceState, error) {
	n := c.LocalePreferences
	if n == nil {
		return nil, nil
	}
	invalid := identity.InvalidInputError{Field: "reference_locale_preferences"}
	p := c.PasswordSignin
	if len(n.Fallbacks) == 0 || c.Session == nil || p == nil || native == nil || !native.reader.Configured() {
		return nil, invalid
	}
	e := c.Session.Native.Execution
	login := p.Native
	if login.Transport != password.CookieSignin || login.Username != nil || login.Phone != nil ||
		login.Session != e.Repository || !passwordSessionIssuanceMatches(*c.Session, login) {
		return nil, invalid
	}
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
	// Keep the native password-only reader even when signin also offers MFA.
	// The graph's multi-method session reader is not a locale credential source.
	factory, err := i18npg.NewPreferenceStoreFactory(d.PostgreSQL, i18npg.PreferenceStoreConfig{
		Supported: supported, CurrentNoticeVersion: n.CurrentNoticeVersion,
		PolicyID: e.PolicyID, PolicyVersion: e.PolicyVersion, AuditRetentionVersion: e.AuditRetentionVersion,
		Authorization: e.Authorization, Clock: e.Clock, CSRFKey: login.CSRFKey, Coordinator: e.Coordinator,
		Session: sessionpg.SessionServiceConfig{Repository: e.Repository, Profile: login.Profile, Validation: validation},
		Audit:   audit, Lifecycle: outbox,
	})
	if err != nil {
		return nil, err
	}
	resolver, err := i18n.NewConfiguredResolver(i18n.ResolverConfig{Registry: n.Registry, Catalogs: catalogs, Fallbacks: n.Fallbacks})
	if err != nil {
		return nil, err
	}
	return &localePreferenceState{store: factory, resolver: resolver, defaultLocale: string(n.Fallbacks[0]), cookie: cookie}, nil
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

// LocalePreferences binds the selected feature to the original password
// session cookie and optional synchronizer (required for writes). Binding does
// not authenticate; each operation checks the current session and exact subject.
func (f FeatureSet) LocalePreferences(credentials i18npg.PreferenceCredentials) (*LocalePreferenceService, error) {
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
	bound, err := selected.store.ForSession(credentials)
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
