//go:build integration

package reference_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"

	authentication "github.com/faustbrian/go-authentication/v2"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	"github.com/faustbrian/go-identity/i18n"
	i18npg "github.com/faustbrian/go-identity/i18n/postgres"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
)

func TestReferencePostgresOTPPreferenceWriteHTTPS(t *testing.T) {
	fixture := &referenceLocalePreferenceOTPWriteFixture{}
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, localePreferences: true, localePreferencesHTTP: true,
		phoneEnrollment: true, phoneOTP: "browser", localePreferenceOTPWrite: fixture,
	}, true)
	if !fixture.configured || !fixture.proved {
		t.Fatal("OTP saved-language journey did not consume genuine phone signin and logout")
	}
}

// The existing registration, email verification, phone enrollment and browser
// OTP journey supplies the original issued cookie and synchronizer. No domain
// state or authenticating record is inserted by this fixture.
type referenceLocalePreferenceOTPWriteFixture struct {
	configured, proved bool
}

func (f *referenceLocalePreferenceOTPWriteFixture) configure(t *testing.T, c *reference.StoreConfiguration, origin string) {
	t.Helper()
	if f.configured || c.LocalePreferences == nil || c.LocalePreferenceReadOnly != nil || c.Phone == nil {
		t.Fatal("OTP writes require the retained preference owner and one explicit mutation selection")
	}
	c.LocalePreferences.SessionProfile = reference.LocalePreferenceSessionOTP
	c.Phone.Issuance.UseStoredLocale = true
	c.HTTPLocalePreferences = &reference.HTTPLocalePreferencesConfiguration{
		Get: true, Set: true, TrustedOrigins: []identityhttp.Origin{identityhttp.Origin(origin)},
	}
	f.configured = true
}

func (f *referenceLocalePreferenceOTPWriteFixture) provePasswordNotSelected(t *testing.T, ctx context.Context, features reference.FeatureSet, user identity.UserID, client *http.Client, base string, cookies []*http.Cookie) {
	t.Helper()
	if !f.configured || len(cookies) != 1 {
		t.Fatal("OTP isolation requires the genuine password cookie")
	}
	store, err := features.LocalePreferences(i18npg.PreferenceCredentials{Bearer: authentication.NewBearerCredential(cookies[0].Value)})
	if err != nil {
		t.Fatal("bind selected OTP preference owner", err)
	}
	if got, err := store.GetPreference(ctx, i18n.PreferenceKey{TenantID: otpTenant, SubjectID: user}); got != (i18n.Preference{}) || !errors.As(err, new(i18n.PreferenceDeniedError)) {
		t.Fatal("direct OTP preference selection tried the retained password factory", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/v1/i18n/preference", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.AddCookie(cookies[0])
	response, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	if err := response.Body.Close(); err != nil || response.StatusCode != http.StatusForbidden || len(response.Cookies()) != 0 {
		t.Fatal("OTP locale route accepted the ordinary password session", response.StatusCode, err)
	}
}

func (f *referenceLocalePreferenceOTPWriteFixture) prove(t *testing.T, ctx context.Context, features reference.FeatureSet, user identity.UserID, client *http.Client, base, origin string, cookies []*http.Cookie, proof string) {
	t.Helper()
	if !f.configured || f.proved || len(cookies) != 1 || !cookies[0].Secure || !cookies[0].HttpOnly {
		t.Fatal("OTP preference proof requires the genuine original browser cookie")
	}
	csrf, err := session.ParseCSRFToken(proof)
	if err != nil {
		t.Fatal("OTP signin did not retain its original synchronizer", err)
	}
	credentials := i18npg.PreferenceCredentials{Bearer: authentication.NewBearerCredential(cookies[0].Value), CSRF: csrf}
	open := func() *reference.LocalePreferenceService {
		t.Helper()
		store, err := features.LocalePreferences(credentials)
		if err != nil {
			t.Fatal("bind selected OTP preference owner", err)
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
		t.Fatal("OTP preference absence became a persisted fallback", err)
	}
	first := i18n.PreferenceCommand{Key: key, Locale: "fi", ConsentNoticeVersion: localePreferenceNotice, CommandID: newID()}
	saved, err := store.SetPreference(ctx, first)
	if err != nil || saved.Locale != "fi" || saved.Version != 1 || saved.ConsentNoticeVersion != localePreferenceNotice {
		t.Fatal("genuine OTP session could not save its native locale", err)
	}
	if got, err := open().GetPreference(ctx, key); err != nil || got != saved {
		t.Fatal("fresh OTP handle did not read the durable saved preference", err)
	}
	cause := localizedGreeting{}
	localized, err := open().Resolve(ctx, key, i18n.ResolveInput{AcceptLanguage: "en", Error: cause})
	if err != nil || localized.Locale != "fi" || localized.Message != "Tervetuloa" || localized.Code != "example.welcome" || !errors.Is(localized, cause) {
		t.Fatal("OTP saved language did not retain localized and machine semantics", err)
	}

	transport := *client
	transport.Jar = nil
	request := func(method, path, body, requestOrigin, synchronizer string, id identity.CommandID) (*http.Response, []byte) {
		t.Helper()
		r, err := http.NewRequestWithContext(ctx, method, base+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		for _, cookie := range cookies {
			r.AddCookie(cookie)
		}
		if method != http.MethodGet {
			r.Header.Set("Content-Type", "application/json")
			r.Header.Set("Origin", requestOrigin)
			r.Header.Set("X-CSRF-Token", synchronizer)
		}
		if id != "" {
			r.Header.Set("Idempotency-Key", string(id))
		}
		r.Header.Set("Accept-Language", "en")
		response, err := transport.Do(r)
		if err != nil {
			t.Fatal("OTP preference HTTPS request", err)
		}
		wire, readErr := io.ReadAll(io.LimitReader(response.Body, 4097))
		closeErr := response.Body.Close()
		if readErr != nil || closeErr != nil || len(wire) > 4096 || !strings.Contains(response.Header.Get("Cache-Control"), "no-store") {
			t.Fatal("OTP preference response bounds or no-store policy changed", readErr, closeErr)
		}
		return response, wire
	}
	locale := func(method, body, requestOrigin, synchronizer string, id identity.CommandID, status int, wantLocale, wantVersion string) {
		t.Helper()
		response, wire := request(method, "/v1/i18n/preference", body, requestOrigin, synchronizer, id)
		if response.StatusCode != status || len(response.Cookies()) != 0 || response.Header.Get("X-CSRF-Token") != "" {
			t.Fatal("OTP locale status changed or a locale operation issued new cookie/proof custody", response.StatusCode, status)
		}
		if status != http.StatusOK && !strings.HasPrefix(response.Header.Get("Content-Type"), "application/json") {
			return
		}
		var value map[string]string
		if err := json.Unmarshal(wire, &value); err != nil {
			t.Fatal("OTP locale response JSON", err)
		}
		if status == http.StatusOK && (len(value) != 3 || value["locale"] != wantLocale || value["version"] != wantVersion || value["noticeVersion"] != "7") {
			t.Fatal("OTP HTTPS locale projection differs from its original native preference")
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
		t.Fatal("native OTP replay followed a newer HTTPS value", err)
	}
	if got, err := open().GetPreference(ctx, key); err != nil || got.Locale != "fi" || got.Version != 3 {
		t.Fatal("native OTP handle did not observe the HTTPS mutation", err)
	}

	response, wire := request(http.MethodPost, "/v1/session/signout", `{}`, origin, proof, "")
	var signedOut sessionhttp.SignOutResponse
	deleted := response.Cookies()
	if response.StatusCode != http.StatusOK || json.Unmarshal(wire, &signedOut) != nil || !signedOut.SignedOut || signedOut.CommitOutcome != "committed" ||
		len(deleted) != 1 || deleted[0].Name != cookies[0].Name || deleted[0].Value != "" || deleted[0].MaxAge != -1 || response.Header.Get("X-CSRF-Token") != "" {
		t.Fatal("actual OTP logout did not commit and clear only the original session cookie", response.StatusCode)
	}
	locale(http.MethodGet, "", "", "", "", http.StatusForbidden, "", "")
	locale(http.MethodPut, english, origin, proof, second, http.StatusForbidden, "", "")
	locale(http.MethodPut, `{"locale":"en","expectedVersion":"3","noticeVersion":"7"}`, origin, proof, newID(), http.StatusForbidden, "", "")
	if got, err := store.GetPreference(ctx, key); got != (i18n.Preference{}) || !errors.As(err, new(i18n.PreferenceDeniedError)) {
		t.Fatal("native OTP preference read survived real logout", err)
	}
	if got, err := store.SetPreference(ctx, first); got != (i18n.Preference{}) || !errors.As(err, new(i18n.PreferenceDeniedError)) {
		t.Fatal("native OTP replay survived real logout", err)
	}
	if _, err := store.Resolve(ctx, key, i18n.ResolveInput{AcceptLanguage: "en", Error: cause}); !errors.As(err, new(i18n.PreferenceDeniedError)) {
		t.Fatal("revoked OTP authority fell back to an unselected locale source", err)
	}
	f.proved = true
}
