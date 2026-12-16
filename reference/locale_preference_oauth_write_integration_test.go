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
	"github.com/faustbrian/go-identity/i18n"
	i18npg "github.com/faustbrian/go-identity/i18n/postgres"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
)

func TestReferencePostgresOAuthPreferenceWriteHTTPS(t *testing.T) {
	for _, scenario := range []struct {
		name       string
		unselected bool
	}{{name: "selected"}, {name: "default-password", unselected: true}} {
		t.Run(scenario.name, func(t *testing.T) {
			fixture := &referenceLocalePreferenceOAuthWriteFixture{unselected: scenario.unselected}
			proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
				postgresBaseline: true, socialOIDC: true, socialOIDCLinkOnly: true,
				localePreferenceOAuthWrite: fixture,
			}, true)
			if !fixture.proved {
				t.Fatal("OAuth locale write did not consume genuine signin and logout")
			}
		})
	}
}

type referenceLocalePreferenceOAuthWriteFixture struct{ proved, unselected bool }

func (f *referenceLocalePreferenceOAuthWriteFixture) configure(t *testing.T, c *reference.StoreConfiguration, origin string) {
	t.Helper()
	configureReferenceSocialSigninHTTP(t, c)
	configureReferenceLocalePreferences(t, c)
	if !f.unselected {
		c.LocalePreferences.SessionProfile = reference.LocalePreferenceSessionOAuth
	}
	c.HTTPLocalePreferences = &reference.HTTPLocalePreferencesConfiguration{
		Get: true, Set: true, TrustedOrigins: []identityhttp.Origin{identityhttp.Origin(origin)},
	}
}

func (f *referenceLocalePreferenceOAuthWriteFixture) prove(t *testing.T, ctx context.Context, features reference.FeatureSet, origin string, provider *referenceSocialOIDCIssuer, client *http.Client, endpoint string, user identity.UserID, passwordCookies []*http.Cookie, passwordCSRF string) {
	t.Helper()
	newID := func() identity.CommandID {
		t.Helper()
		id, err := identity.NewCommandID()
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	key := i18n.PreferenceKey{TenantID: otpTenant, SubjectID: user}
	invoke := func(method string, cookie *http.Cookie, proof, body, requestOrigin string, id identity.CommandID, wantStatus int) i18n.Preference {
		t.Helper()
		r, err := http.NewRequestWithContext(ctx, method, endpoint+"/v1/i18n/preference", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		r.AddCookie(cookie)
		if method == http.MethodPut {
			r.Header.Set("Content-Type", "application/json")
			r.Header.Set("Origin", requestOrigin)
			r.Header.Set("X-CSRF-Token", proof)
			r.Header.Set("Idempotency-Key", string(id))
		}
		transport := *client
		transport.Jar = nil
		response, err := transport.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		wire, readErr := io.ReadAll(io.LimitReader(response.Body, 4097))
		closeErr := response.Body.Close()
		if readErr != nil || closeErr != nil || len(wire) > 4096 || response.StatusCode != wantStatus || response.TLS == nil || len(response.TLS.VerifiedChains) == 0 ||
			len(response.Cookies()) != 0 || response.Header.Get("X-CSRF-Token") != "" || !strings.Contains(response.Header.Get("Cache-Control"), "no-store") {
			t.Fatal("OAuth preference response changed status, HTTPS or original custody", response.StatusCode, wantStatus, readErr, closeErr)
		}
		if wantStatus != http.StatusOK {
			if method == http.MethodGet {
				code := "denied"
				if wantStatus == http.StatusNotFound {
					code = "preference_absent"
				}
				var failure map[string]string
				if json.Unmarshal(wire, &failure) != nil || len(failure) != 1 || failure["error"] != code {
					t.Fatal("OAuth preference GET disclosed a locale or changed its absence/denial envelope")
				}
			}
			return i18n.Preference{}
		}
		var value map[string]string
		if json.Unmarshal(wire, &value) != nil || len(value) != 3 || value["noticeVersion"] != "7" {
			t.Fatal("OAuth preference projection changed")
		}
		var version uint64
		switch value["version"] {
		case "1":
			version = 1
		case "2":
			version = 2
		default:
			t.Fatal("unexpected preference version")
		}
		return i18n.Preference{Locale: value["locale"], Version: version, ConsentNoticeVersion: 7}
	}
	request := func(cookie *http.Cookie, proof, body, requestOrigin string, id identity.CommandID, wantStatus int) i18n.Preference {
		t.Helper()
		return invoke(http.MethodPut, cookie, proof, body, requestOrigin, id, wantStatus)
	}
	get := func(cookie *http.Cookie, wantStatus int) i18n.Preference {
		t.Helper()
		return invoke(http.MethodGet, cookie, "", "", "", "", wantStatus)
	}
	const firstBody = `{"locale":"fi","expectedVersion":"0","noticeVersion":"7"}`
	if len(passwordCookies) != 1 {
		t.Fatal("missing genuine password cookie")
	}
	if !f.unselected {
		request(passwordCookies[0], passwordCSRF, firstBody, origin, newID(), http.StatusForbidden)
	}
	proveReferenceSocialSigninHTTPWithSource(t, ctx, client, endpoint, origin, provider, user, false, false,
		func(_ *http.Client, cookie *http.Cookie, proof string) func() {
			exchanges := provider.exchanges.Load()
			csrf, err := session.ParseCSRFToken(proof)
			if err != nil {
				t.Fatal(err)
			}
			credentials := i18npg.PreferenceCredentials{Bearer: authentication.NewBearerCredential(cookie.Value), CSRF: csrf}
			open := func() *reference.LocalePreferenceService {
				t.Helper()
				store, err := features.LocalePreferences(credentials)
				if err != nil {
					t.Fatal(err)
				}
				return store
			}
			store := open()
			if f.unselected {
				get(cookie, http.StatusForbidden)
				request(cookie, proof, firstBody, origin, newID(), http.StatusForbidden)
				if got, err := store.SetPreference(ctx, i18n.PreferenceCommand{Key: key, Locale: "fi", ConsentNoticeVersion: 7, CommandID: newID()}); got != (i18n.Preference{}) || !errors.As(err, new(i18n.PreferenceDeniedError)) {
					t.Fatal("default password writer implicitly selected OAuth", err)
				}
				return func() { f.proved = true }
			}
			if got, err := store.GetPreference(ctx, key); got != (i18n.Preference{}) || !errors.As(err, new(i18n.PreferenceNotFoundError)) {
				t.Fatal("OAuth absence became a persisted default", err)
			}
			get(cookie, http.StatusNotFound)
			id := newID()
			request(cookie, proof, firstBody, "https://unselected.example", id, http.StatusForbidden)
			request(cookie, "", firstBody, origin, id, http.StatusForbidden)
			request(cookie, proof, `{"locale":"sv","expectedVersion":"0","noticeVersion":"7"}`, origin, id, http.StatusBadRequest)
			first := request(cookie, proof, firstBody, origin, id, http.StatusOK)
			if first.Locale != "fi" || first.Version != 1 {
				t.Fatal("original OAuth cookie could not save locale")
			}
			if got := get(cookie, http.StatusOK); got != first {
				t.Fatal("OAuth HTTPS GET did not return the exact Finnish PUT preference")
			}
			second := request(cookie, proof, `{"locale":"en","expectedVersion":"1","noticeVersion":"7"}`, origin, newID(), http.StatusOK)
			if second.Locale != "en" || second.Version != 2 {
				t.Fatal("OAuth CAS did not advance once")
			}
			if got := get(cookie, http.StatusOK); got != second {
				t.Fatal("OAuth HTTPS GET did not return the exact English PUT preference")
			}
			if replay := request(cookie, proof, firstBody, origin, id, http.StatusOK); replay != first {
				t.Fatal("OAuth historical replay followed current preference")
			}
			if got, err := open().GetPreference(ctx, key); err != nil || got.Locale != "en" || got.Version != 2 {
				t.Fatal("OAuth HTTPS write was not durable", err)
			}
			if got, err := store.SetPreference(ctx, i18n.PreferenceCommand{Key: key, Locale: "fi", ConsentNoticeVersion: 7, CommandID: id}); err != nil || got.Locale != first.Locale || got.Version != first.Version {
				t.Fatal("native OAuth retry did not retain the original HTTPS result", err)
			}
			if got := get(cookie, http.StatusOK); got != second {
				t.Fatal("native historical replay rewrote the current HTTPS preference")
			}
			wrong := key
			wrong.SubjectID = "AAAAAAAAAAAAAAAAAAAAeQ"
			if got, err := store.SetPreference(ctx, i18n.PreferenceCommand{Key: wrong, Locale: "fi", ConsentNoticeVersion: 7, CommandID: newID()}); got != (i18n.Preference{}) || !errors.As(err, new(i18n.PreferenceDeniedError)) {
				t.Fatal("OAuth locale writer crossed subjects", err)
			}
			wrong = key
			wrong.TenantID = "other-tenant"
			if got, err := store.SetPreference(ctx, i18n.PreferenceCommand{Key: wrong, Locale: "fi", ConsentNoticeVersion: 7, CommandID: newID()}); got != (i18n.Preference{}) || !errors.As(err, new(identity.UnavailableError)) {
				t.Fatal("OAuth locale writer crossed tenants", err)
			}
			if provider.exchanges.Load() != exchanges {
				t.Fatal("locale mutation exchanged or renewed OAuth authority")
			}
			return func() {
				get(cookie, http.StatusForbidden)
				request(cookie, proof, firstBody, origin, id, http.StatusForbidden)
				if got, err := store.GetPreference(ctx, key); got != (i18n.Preference{}) || !errors.As(err, new(i18n.PreferenceDeniedError)) {
					t.Fatal("OAuth locale read survived real logout", err)
				}
				f.proved = true
			}
		}, nil, "reference-locale-oauth-write")
}
