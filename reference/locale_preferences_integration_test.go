//go:build integration

package reference_test

import (
	"context"
	"errors"
	"net/http"
	"testing"

	authentication "github.com/faustbrian/go-authentication/v2"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/i18n"
	i18npg "github.com/faustbrian/go-identity/i18n/postgres"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
)

const localePreferenceNotice = 7

type localizedGreeting struct{}

func (localizedGreeting) Error() string                     { return "welcome" }
func (localizedGreeting) ErrorIdentity() i18n.ErrorIdentity { return "example.welcome" }
func (localizedGreeting) SafeParameters() []i18n.SafeParameter {
	return nil
}

func TestReferencePostgresLocalePreferences(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, localePreferences: true})
}

func configureReferenceLocalePreferences(t *testing.T, c *reference.StoreConfiguration) {
	t.Helper()
	registry := i18n.NewErrorRegistry()
	if err := registry.Register("example.welcome", "welcome", i18n.ParameterSchema{}); err != nil {
		t.Fatal(err)
	}
	c.LocalePreferences = &reference.LocalePreferenceConfiguration{
		Registry: registry,
		Catalogs: []i18n.Catalog{
			{Locale: "en", Version: 1, Messages: []i18n.Message{{ID: "welcome", Template: "Welcome"}}},
			{Locale: "fi", Version: 1, Messages: []i18n.Message{{ID: "welcome", Template: "Tervetuloa"}}},
		},
		Fallbacks: []i18n.Locale{"en"}, CurrentNoticeVersion: localePreferenceNotice,
	}
}

func proveReferenceLocalePreferences(t *testing.T, ctx context.Context, features reference.FeatureSet, user identity.UserID, cookies []*http.Cookie, csrf string) {
	t.Helper()
	if len(cookies) != 1 {
		t.Fatal("expected the original password session cookie")
	}
	token, err := session.ParseCSRFToken(csrf)
	if err != nil {
		t.Fatal(err)
	}
	credentials := i18npg.PreferenceCredentials{Bearer: authentication.NewBearerCredential(cookies[0].Value), CSRF: token}
	open := func() *reference.LocalePreferenceService {
		t.Helper()
		prefs, err := features.LocalePreferences(credentials)
		if err != nil {
			t.Fatal("bind locale preferences", err)
		}
		return prefs
	}
	key := i18n.PreferenceKey{TenantID: otpTenant, SubjectID: user}
	cause := localizedGreeting{}
	input := i18n.ResolveInput{AcceptLanguage: "en", Error: cause}
	assertLocale := func(prefs *reference.LocalePreferenceService, input i18n.ResolveInput, locale, text string) {
		t.Helper()
		result, err := prefs.Resolve(ctx, key, input)
		if err != nil || result.Locale != locale || result.Message != text || result.Code != "example.welcome" ||
			result.MessageID != "welcome" || !errors.Is(result, cause) {
			t.Fatalf("want %s with unchanged machine semantics; got locale %q, err %v", locale, result.Locale, err)
		}
	}
	writer := open()
	assertLocale(writer, input, "en", "Welcome")
	id, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	command := i18n.PreferenceCommand{Key: key, Locale: "fi", ConsentNoticeVersion: localePreferenceNotice, CommandID: id}
	saved, err := writer.SetPreference(ctx, command)
	if err != nil || saved.Locale != "fi" || saved.Version != 1 || saved.ConsentNoticeVersion != localePreferenceNotice {
		t.Fatal("save Finnish from the authenticated Reference graph", err)
	}
	reader := open()
	if replay, err := reader.SetPreference(ctx, command); err != nil || replay != saved {
		t.Fatal("retry must return the original saved preference", err)
	}
	loaded, err := reader.GetPreference(ctx, key)
	if err != nil || loaded != saved {
		t.Fatal("read the durable preference using a new handle", err)
	}
	assertLocale(reader, input, "fi", "Tervetuloa")
	input.Explicit = "en"
	assertLocale(reader, input, "en", "Welcome")
}
