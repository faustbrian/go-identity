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

func TestReferencePostgresPasskeyPreferenceWriteHTTPS(t *testing.T) {
	fixture := &referencePasskeyLocaleWriteFixture{}
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, passkey: true, passkeySessionHTTP: true,
		localePreferences: true, localePreferencesHTTP: true, localePasskeyWrite: fixture,
	}, true)
	if !fixture.configured || !fixture.passwordDenied || !fixture.proved || !fixture.checkedAfterLogout {
		t.Fatal("passkey saved-language journey did not consume genuine signin and logout")
	}
}

// The retained WebAuthn journey registers and verifies the actual authenticator,
// then supplies its original issued cookie and synchronizer. No authenticating
// record, session, proof or saved preference is seeded by this fixture.
type referencePasskeyLocaleWriteFixture struct {
	configured, passwordDenied, proved, checkedAfterLogout bool
	now                                                    func() time.Time
	origin                                                 string
}

func (f *referencePasskeyLocaleWriteFixture) configure(t *testing.T, c *reference.StoreConfiguration, origin string) {
	t.Helper()
	if f.configured || c.LocalePreferences == nil || c.LocalePreferenceReadOnly != nil || c.Passkey == nil ||
		c.Passkey.TOTP != nil || c.Session == nil || !c.Session.Passkey {
		t.Fatal("passkey writes require one explicitly selected native passkey-only session owner")
	}
	c.LocalePreferences.SessionProfile = reference.LocalePreferenceSessionPasskey
	c.HTTPLocalePreferences = &reference.HTTPLocalePreferencesConfiguration{
		Get: true, Set: true, TrustedOrigins: []identityhttp.Origin{identityhttp.Origin(origin)},
	}
	f.now = c.Session.Native.Execution.Clock.Now
	f.origin = origin
	f.configured = true
}

func (f *referencePasskeyLocaleWriteFixture) provePasswordNotSelected(t *testing.T, ctx context.Context, features reference.FeatureSet, user identity.UserID, client *http.Client, base string, cookies []*http.Cookie, proof string) {
	t.Helper()
	if !f.configured || f.passwordDenied || len(cookies) != 1 {
		t.Fatal("passkey isolation requires the genuine original password cookie")
	}
	csrf, err := session.ParseCSRFToken(proof)
	if err != nil {
		t.Fatal("password signin did not retain its synchronizer", err)
	}
	store, err := features.LocalePreferences(i18npg.PreferenceCredentials{Bearer: authentication.NewBearerCredential(cookies[0].Value), CSRF: csrf})
	if err != nil {
		t.Fatal("bind selected passkey preference owner", err)
	}
	key := i18n.PreferenceKey{TenantID: otpTenant, SubjectID: user}
	if got, err := store.GetPreference(ctx, key); got != (i18n.Preference{}) || !errors.As(err, new(i18n.PreferenceDeniedError)) {
		t.Fatal("selected passkey preference reader accepted the password profile", err)
	}
	id, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	command := i18n.PreferenceCommand{Key: key, Locale: "fi", ConsentNoticeVersion: localePreferenceNotice, CommandID: id}
	if got, err := store.SetPreference(ctx, command); got != (i18n.Preference{}) || !errors.As(err, new(i18n.PreferenceDeniedError)) {
		t.Fatal("selected passkey preference writer accepted the password profile", err)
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
			t.Fatal("passkey locale HTTPS selection accepted the password session or issued custody", method, response.StatusCode, err)
		}
	}
	f.passwordDenied = true
}

func (f *referencePasskeyLocaleWriteFixture) prove(t *testing.T, ctx context.Context, features reference.FeatureSet, user identity.UserID, client *http.Client, base, origin string, cookies []*http.Cookie, proof string) func() {
	t.Helper()
	if !f.configured || !f.passwordDenied || f.proved || len(cookies) != 1 || !cookies[0].Secure || !cookies[0].HttpOnly || !strings.HasPrefix(base, "https://") {
		t.Fatal("passkey locale proof requires the genuine original secure browser cookie")
	}
	csrf, err := session.ParseCSRFToken(proof)
	if err != nil {
		t.Fatal("passkey signin did not retain its original synchronizer", err)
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
		t.Fatal("passkey preference witness lacks the original live session", err)
	}
	originalSpec, err := original.Session.Bindings()
	if err != nil || originalSpec.UserID != user || originalSpec.Authentication.Kind != session.AuthenticationVerified || originalSpec.Authentication.Proof.Method != "passkey" {
		t.Fatal("saved language must consume actual passkey authentication", err)
	}
	originalAuthority, err := originalSpec.Authority.Bindings()
	if err != nil || !originalAuthority.Factor.Present || !originalAuthority.Passkey.Present || originalAuthority.Organization.Present {
		t.Fatal("original passkey factor authority absent", err)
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
			t.Fatal("bind selected passkey preference owner", err)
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
		t.Fatal("passkey preference absence became a persisted fallback", err)
	}
	first := i18n.PreferenceCommand{Key: key, Locale: "fi", ConsentNoticeVersion: localePreferenceNotice, CommandID: newID()}
	saved, err := store.SetPreference(ctx, first)
	if err != nil || saved.Locale != "fi" || saved.Version != 1 || saved.ConsentNoticeVersion != localePreferenceNotice {
		t.Fatal("genuine passkey session could not save its native locale", err)
	}
	if got, err := open().GetPreference(ctx, key); err != nil || got != saved {
		t.Fatal("fresh passkey handle did not read the durable saved preference", err)
	}
	cause := localizedGreeting{}
	localized, err := open().Resolve(ctx, key, i18n.ResolveInput{AcceptLanguage: "en", Error: cause})
	if err != nil || localized.Locale != "fi" || localized.Message != "Tervetuloa" || localized.Code != "example.welcome" || !errors.Is(localized, cause) {
		t.Fatal("passkey saved language did not retain localized and machine semantics", err)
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
			t.Fatal("passkey preference HTTPS request", err)
		}
		wire, readErr := io.ReadAll(io.LimitReader(response.Body, 4097))
		closeErr := response.Body.Close()
		if readErr != nil || closeErr != nil || len(wire) > 4096 || !strings.Contains(response.Header.Get("Cache-Control"), "no-store") {
			t.Fatal("passkey preference response bounds or no-store policy changed", readErr, closeErr)
		}
		if response.StatusCode != status || len(response.Cookies()) != 0 || response.Header.Get("X-CSRF-Token") != "" {
			t.Fatal("passkey locale status changed or issued new cookie/proof custody", response.StatusCode, status)
		}
		if status != http.StatusOK {
			return
		}
		var value map[string]string
		if err := json.Unmarshal(wire, &value); err != nil || len(value) != 3 || value["locale"] != wantLocale || value["version"] != wantVersion || value["noticeVersion"] != "7" {
			t.Fatal("passkey HTTPS preference differs from its durable original projection", err)
		}
	}
	locale(http.MethodGet, "", "", "", "", http.StatusOK, "fi", "1")
	const english = `{"locale":"en","expectedVersion":"1","noticeVersion":"7"}`
	second := newID()
	locale(http.MethodPut, english, "https://unselected.example", proof, second, http.StatusForbidden, "", "")
	locale(http.MethodPut, english, origin, "", second, http.StatusForbidden, "", "")
	locale(http.MethodPut, english, origin, proof, second, http.StatusOK, "en", "2")
	locale(http.MethodPut, `{"locale":"fi","expectedVersion":"2","noticeVersion":"7"}`, origin, proof, newID(), http.StatusOK, "fi", "3")
	locale(http.MethodPut, english, origin, proof, second, http.StatusOK, "en", "2")
	locale(http.MethodGet, "", "", "", "", http.StatusOK, "fi", "3")
	if got, err := open().SetPreference(ctx, first); err != nil || got != saved {
		t.Fatal("native passkey replay followed a newer HTTPS value", err)
	}
	if got, err := open().GetPreference(ctx, key); err != nil || got.Locale != "fi" || got.Version != 3 {
		t.Fatal("native passkey handle did not observe the HTTPS mutation", err)
	}
	current, err := sessions.Get(ctx, read)
	if err != nil || !current.Authenticated {
		t.Fatal("saved-language operations invalidated the original passkey session", err)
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
		t.Fatal("saved-language operations extended original passkey lifetime", err)
	}
	f.proved = true
	return func() {
		locale(http.MethodGet, "", "", "", "", http.StatusForbidden, "", "")
		locale(http.MethodPut, english, origin, proof, second, http.StatusForbidden, "", "")
		locale(http.MethodPut, `{"locale":"en","expectedVersion":"3","noticeVersion":"7"}`, origin, proof, newID(), http.StatusForbidden, "", "")
		if got, err := store.GetPreference(ctx, key); got != (i18n.Preference{}) || !errors.As(err, new(i18n.PreferenceDeniedError)) {
			t.Fatal("native passkey preference read survived real logout", err)
		}
		if got, err := store.SetPreference(ctx, first); got != (i18n.Preference{}) || !errors.As(err, new(i18n.PreferenceDeniedError)) {
			t.Fatal("native passkey original replay survived real logout", err)
		}
		fresh := i18n.PreferenceCommand{Key: key, Locale: "en", ExpectedVersion: 3, ConsentNoticeVersion: localePreferenceNotice, CommandID: newID()}
		if got, err := open().SetPreference(ctx, fresh); got != (i18n.Preference{}) || !errors.As(err, new(i18n.PreferenceDeniedError)) {
			t.Fatal("fresh native passkey preference write survived real logout", err)
		}
		if _, err := store.Resolve(ctx, key, i18n.ResolveInput{AcceptLanguage: "en", Error: cause}); !errors.As(err, new(i18n.PreferenceDeniedError)) {
			t.Fatal("revoked passkey authority fell back to an unselected locale source", err)
		}
		f.checkedAfterLogout = true
	}
}
