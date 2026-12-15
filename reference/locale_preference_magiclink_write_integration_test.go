//go:build integration

package reference_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"

	authentication "github.com/faustbrian/go-authentication/v2"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/i18n"
	i18npg "github.com/faustbrian/go-identity/i18n/postgres"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
)

func TestReferencePostgresMagicLinkPreferenceWriteHTTPS(t *testing.T) {
	fixture := &referenceMagicLinkLocaleWriteFixture{}
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline:  true,
		localePreferences: true, localePreferencesHTTP: true, localeMagicLinkWrite: fixture,
	}, false, true)
	if !fixture.configured || !fixture.passwordDenied || !fixture.proved || !fixture.checkedAfterLogout {
		t.Fatal("magiclink saved-language journey did not consume genuine signin and logout")
	}
}

// The retained registration/email-confirmation and delivered MagicLink journey
// supplies the actual issued cookie and synchronizer. No authenticating record,
// session, proof or saved preference is seeded by this fixture.
type referenceMagicLinkLocaleWriteFixture struct {
	configured, passwordDenied, proved, checkedAfterLogout bool
	now                                                    func() time.Time
	origin                                                 string
	subject                                                identity.UserID
}

func (f *referenceMagicLinkLocaleWriteFixture) configure(t *testing.T, c *reference.StoreConfiguration, origin string) {
	t.Helper()
	if f.configured || c.LocalePreferences == nil || c.LocalePreferenceReadOnly != nil || c.MagicLink == nil ||
		c.MagicLink.TOTP != nil || c.MagicLink.Consume == nil || c.MagicLink.Consume.MFA != nil || c.Session == nil {
		t.Fatal("magiclink writes require one explicitly selected native magiclink-only session owner")
	}
	c.LocalePreferences.SessionProfile = reference.LocalePreferenceSessionMagicLink
	c.HTTPLocalePreferences = &reference.HTTPLocalePreferencesConfiguration{
		Get: true, Set: true, TrustedOrigins: []identityhttp.Origin{identityhttp.Origin(origin)},
	}
	f.now = c.Session.Native.Execution.Clock.Now
	f.origin = origin
	f.configured = true
}

func (f *referenceMagicLinkLocaleWriteFixture) provePasswordNotSelected(t *testing.T, ctx context.Context, features reference.FeatureSet, user identity.UserID, client *http.Client, base string, cookies []*http.Cookie, proof string) {
	t.Helper()
	if !f.configured || f.passwordDenied || len(cookies) != 1 {
		t.Fatal("magiclink isolation requires the genuine original password cookie")
	}
	csrf, err := session.ParseCSRFToken(proof)
	if err != nil {
		t.Fatal("password signin did not retain its synchronizer", err)
	}
	store, err := features.LocalePreferences(i18npg.PreferenceCredentials{Bearer: authentication.NewBearerCredential(cookies[0].Value), CSRF: csrf})
	if err != nil {
		t.Fatal("bind selected magiclink preference owner", err)
	}
	key := i18n.PreferenceKey{TenantID: otpTenant, SubjectID: user}
	if got, err := store.GetPreference(ctx, key); got != (i18n.Preference{}) || !errors.As(err, new(i18n.PreferenceDeniedError)) {
		t.Fatal("selected magiclink preference reader accepted the password profile", err)
	}
	id, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	command := i18n.PreferenceCommand{Key: key, Locale: "fi", ConsentNoticeVersion: localePreferenceNotice, CommandID: id}
	if got, err := store.SetPreference(ctx, command); got != (i18n.Preference{}) || !errors.As(err, new(i18n.PreferenceDeniedError)) {
		t.Fatal("selected magiclink preference writer accepted the password profile", err)
	}
	transport := *client
	transport.Jar = nil
	for _, method := range []string{http.MethodGet, http.MethodPut} {
		var body io.Reader
		if method == http.MethodPut {
			body = strings.NewReader(`{"locale":"fi","expectedVersion":"0","noticeVersion":"7"}`)
		}
		request, err := http.NewRequestWithContext(ctx, method, base+"/v1/i18n/preference", body)
		if err != nil {
			t.Fatal(err)
		}
		request.AddCookie(cookies[0])
		if method == http.MethodPut {
			request.Header.Set("Content-Type", "application/json")
			request.Header.Set("Origin", f.origin)
			request.Header.Set("X-CSRF-Token", proof)
			request.Header.Set("Idempotency-Key", string(id))
		}
		response, err := transport.Do(request)
		if err != nil {
			t.Fatal("password-profile locale HTTPS request", err)
		}
		if err := response.Body.Close(); err != nil || response.StatusCode != http.StatusForbidden || len(response.Cookies()) != 0 || response.Header.Get("X-CSRF-Token") != "" {
			t.Fatal("magiclink locale HTTPS selection accepted the password session or issued custody", method, response.StatusCode, err)
		}
	}
	f.passwordDenied = true
	f.subject = user
}

func (f *referenceMagicLinkLocaleWriteFixture) prove(t *testing.T, ctx context.Context, features reference.FeatureSet, client *http.Client, base, origin string, cookies []*http.Cookie, proof string) func() {
	t.Helper()
	if !f.configured || !f.passwordDenied || f.proved || len(cookies) != 1 || !cookies[0].Secure || !cookies[0].HttpOnly || !strings.HasPrefix(base, "https://") {
		t.Fatal("magiclink locale proof requires the genuine original secure browser cookie")
	}
	csrf, err := session.ParseCSRFToken(proof)
	if err != nil {
		t.Fatal("magiclink signin did not retain its original synchronizer", err)
	}
	token, err := session.ParseToken(cookies[0].Value)
	if err != nil {
		t.Fatal(err)
	}
	credential, err := session.NewCredential(session.CredentialCookie, token)
	if err != nil {
		t.Fatal(err)
	}
	sessions, err := features.Sessions()
	if err != nil {
		t.Fatal(err)
	}
	read := session.GetRequest{TenantID: otpTenant, Credential: credential}
	original, err := sessions.Get(ctx, read)
	if err != nil || !original.Authenticated {
		t.Fatal("magiclink preference witness lacks the original live session", err)
	}
	originalSpec, err := original.Session.Bindings()
	if err != nil || originalSpec.UserID != f.subject || originalSpec.Authentication.Kind != session.AuthenticationMagicLink {
		t.Fatal("saved language must consume actual magiclink authentication", err)
	}
	user := originalSpec.UserID
	metadata, err := original.Session.MagicLinkAuthentication().Bindings()
	if err != nil || metadata.IdentifierID == "" || metadata.IdentifierVersion == 0 || metadata.VerificationVersion == 0 {
		t.Fatal("MagicLink authentication lost its original verified-email provenance", err)
	}
	originalAuthority, err := originalSpec.Authority.Bindings()
	if err != nil || originalAuthority.Factor.Present || originalAuthority.Passkey.Present || originalAuthority.Organization.Present {
		t.Fatal("saved language substituted another authority dimension for single-factor MagicLink", err)
	}
	originalCSRF, err := original.Session.CSRFState().Bindings()
	if err != nil {
		t.Fatal(err)
	}
	originalLifetime, err := original.Session.Lifetime(f.now())
	if err != nil {
		t.Fatal(err)
	}
	credentials := i18npg.PreferenceCredentials{Bearer: authentication.NewBearerCredential(cookies[0].Value), CSRF: csrf}
	open := func() *reference.LocalePreferenceService {
		t.Helper()
		store, err := features.LocalePreferences(credentials)
		if err != nil {
			t.Fatal("bind selected magiclink preference owner", err)
		}
		return store
	}
	newID := func() identity.CommandID {
		t.Helper()
		id, err := identity.NewCommandID()
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	key := i18n.PreferenceKey{TenantID: otpTenant, SubjectID: user}
	store := open()
	if got, err := store.GetPreference(ctx, key); got != (i18n.Preference{}) || !errors.As(err, new(i18n.PreferenceNotFoundError)) {
		t.Fatal("magiclink preference absence became a persisted fallback", err)
	}
	first := i18n.PreferenceCommand{Key: key, Locale: "fi", ConsentNoticeVersion: localePreferenceNotice, CommandID: newID()}
	wrongCSRF, err := session.NewCSRFToken()
	if err != nil {
		t.Fatal(err)
	}
	wrong, err := features.LocalePreferences(i18npg.PreferenceCredentials{Bearer: credentials.Bearer, CSRF: wrongCSRF})
	if err != nil {
		t.Fatal(err)
	}
	denied := first
	denied.CommandID = newID()
	if got, err := wrong.SetPreference(ctx, denied); got != (i18n.Preference{}) || !errors.As(err, new(i18n.PreferenceDeniedError)) {
		t.Fatal("native MagicLink preference mutation accepted a foreign synchronizer", err)
	}
	saved, err := store.SetPreference(ctx, first)
	if err != nil || saved.Locale != "fi" || saved.Version != 1 || saved.ConsentNoticeVersion != localePreferenceNotice {
		t.Fatal("genuine magiclink session could not save its native locale", err)
	}
	if got, err := open().GetPreference(ctx, key); err != nil || got != saved {
		t.Fatal("fresh magiclink handle did not read the durable saved preference", err)
	}
	cause := localizedGreeting{}
	localized, err := open().Resolve(ctx, key, i18n.ResolveInput{AcceptLanguage: "en", Error: cause})
	if err != nil || localized.Locale != "fi" || localized.Message != "Tervetuloa" || localized.Code != "example.welcome" || !errors.Is(localized, cause) {
		t.Fatal("magiclink saved language did not retain localized and machine semantics", err)
	}

	transport := *client
	transport.Jar = nil
	locale := func(method, body, requestOrigin, synchronizer string, id identity.CommandID, status int, wantLocale, wantVersion string) {
		t.Helper()
		request, err := http.NewRequestWithContext(ctx, method, base+"/v1/i18n/preference", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		request.AddCookie(cookies[0])
		request.Header.Set("Accept-Language", "en")
		if method != http.MethodGet {
			request.Header.Set("Content-Type", "application/json")
			request.Header.Set("Origin", requestOrigin)
			request.Header.Set("X-CSRF-Token", synchronizer)
			request.Header.Set("Idempotency-Key", string(id))
		}
		response, err := transport.Do(request)
		if err != nil {
			t.Fatal("magiclink preference HTTPS request", err)
		}
		wire, readErr := io.ReadAll(io.LimitReader(response.Body, 4097))
		closeErr := response.Body.Close()
		if readErr != nil || closeErr != nil || len(wire) > 4096 || !strings.Contains(response.Header.Get("Cache-Control"), "no-store") {
			t.Fatal("magiclink preference response bounds or no-store policy changed", readErr, closeErr)
		}
		if response.StatusCode != status || len(response.Cookies()) != 0 || response.Header.Get("X-CSRF-Token") != "" {
			t.Fatal("magiclink locale status changed or issued new cookie/proof custody", response.StatusCode, status)
		}
		if status != http.StatusOK {
			return
		}
		var value map[string]string
		if err := json.Unmarshal(wire, &value); err != nil || len(value) != 3 || value["locale"] != wantLocale || value["version"] != wantVersion || value["noticeVersion"] != "7" {
			t.Fatal("magiclink HTTPS preference differs from its durable original projection", err)
		}
	}
	locale(http.MethodGet, "", "", "", "", http.StatusOK, "fi", "1")
	const english = `{"locale":"en","expectedVersion":"1","noticeVersion":"7"}`
	second := newID()
	locale(http.MethodPut, english, "https://unselected.example", proof, second, http.StatusForbidden, "", "")
	locale(http.MethodPut, english, origin, "", second, http.StatusForbidden, "", "")
	foreignProof, err := wrongCSRF.Reveal()
	if err != nil {
		t.Fatal(err)
	}
	locale(http.MethodPut, english, origin, foreignProof, newID(), http.StatusForbidden, "", "")
	locale(http.MethodPut, english, origin, proof, second, http.StatusOK, "en", "2")
	locale(http.MethodPut, `{"locale":"fi","expectedVersion":"2","noticeVersion":"7"}`, origin, proof, newID(), http.StatusOK, "fi", "3")
	locale(http.MethodPut, english, origin, proof, second, http.StatusOK, "en", "2")
	locale(http.MethodGet, "", "", "", "", http.StatusOK, "fi", "3")
	if got, err := open().SetPreference(ctx, first); err != nil || got != saved {
		t.Fatal("native magiclink replay followed a newer HTTPS value", err)
	}
	if got, err := open().GetPreference(ctx, key); err != nil || got.Locale != "fi" || got.Version != 3 {
		t.Fatal("native magiclink handle did not observe the HTTPS mutation", err)
	}
	current, err := sessions.Get(ctx, read)
	if err != nil || !current.Authenticated {
		t.Fatal("saved-language operations invalidated the original magiclink session", err)
	}
	currentSpec, err := current.Session.Bindings()
	if err != nil || !reflect.DeepEqual(currentSpec, originalSpec) {
		t.Fatal("saved-language operations replaced or renewed original session, authentication or factor authority", err)
	}
	currentCSRF, err := current.Session.CSRFState().Bindings()
	if err != nil || currentCSRF != originalCSRF {
		t.Fatal("saved-language operations changed original synchronizer state", err)
	}
	currentLifetime, err := current.Session.Lifetime(f.now())
	if err != nil || !currentLifetime.AbsoluteExpiresAt.Equal(originalLifetime.AbsoluteExpiresAt) || !currentLifetime.ExpiresAt.Equal(originalLifetime.ExpiresAt) {
		t.Fatal("saved-language operations extended original magiclink lifetime", err)
	}
	f.proved = true
	return func() {
		locale(http.MethodGet, "", "", "", "", http.StatusForbidden, "", "")
		locale(http.MethodPut, english, origin, proof, second, http.StatusForbidden, "", "")
		locale(http.MethodPut, `{"locale":"en","expectedVersion":"3","noticeVersion":"7"}`, origin, proof, newID(), http.StatusForbidden, "", "")
		if got, err := store.GetPreference(ctx, key); got != (i18n.Preference{}) || !errors.As(err, new(i18n.PreferenceDeniedError)) {
			t.Fatal("native magiclink preference read survived real logout", err)
		}
		if got, err := store.SetPreference(ctx, first); got != (i18n.Preference{}) || !errors.As(err, new(i18n.PreferenceDeniedError)) {
			t.Fatal("native magiclink original replay survived real logout", err)
		}
		fresh := i18n.PreferenceCommand{Key: key, Locale: "en", ExpectedVersion: 3, ConsentNoticeVersion: localePreferenceNotice, CommandID: newID()}
		if got, err := open().SetPreference(ctx, fresh); got != (i18n.Preference{}) || !errors.As(err, new(i18n.PreferenceDeniedError)) {
			t.Fatal("fresh native magiclink preference write survived real logout", err)
		}
		if _, err := store.Resolve(ctx, key, i18n.ResolveInput{AcceptLanguage: "en", Error: cause}); !errors.As(err, new(i18n.PreferenceDeniedError)) {
			t.Fatal("revoked magiclink authority fell back to an unselected locale source", err)
		}
		f.checkedAfterLogout = true
	}
}
