//go:build integration

package reference_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"

	authentication "github.com/faustbrian/go-authentication/v2"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/i18n"
	i18npg "github.com/faustbrian/go-identity/i18n/postgres"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
)

func TestReferencePostgresNativeSavedLocaleReadOnlyHTTPS(t *testing.T) {
	for _, profile := range []reference.LocalePreferenceReadProfile{reference.LocalePreferenceReadOTP, reference.LocalePreferenceReadPasskey} {
		for _, stored := range []bool{false, true} {
			name := "phone-otp"
			if profile == reference.LocalePreferenceReadPasskey {
				name = "passkey"
			}
			if stored {
				name += "/saved"
			} else {
				name += "/absent"
			}
			t.Run(name, func(t *testing.T) {
				fixture := &referenceLocalePreferenceReadOnlyFixture{profile: profile, stored: stored}
				extensions := signupGraphExtensions{postgresBaseline: true, localePreferences: true, localePreferenceReadOnly: fixture}
				if profile == reference.LocalePreferenceReadPasskey {
					extensions.passkey = true
					extensions.passkeySessionHTTP = true
				} else {
					extensions.phoneEnrollment = true
					extensions.phoneOTP = "browser"
				}
				proveReferenceSignupGraphExtensions(t, false, extensions, true)
				if !fixture.prepared || !fixture.checked || !fixture.checkedAfterLogout {
					t.Fatal("locale GET did not consume the genuine native session before and after logout")
				}
			})
		}
	}
}

// Authentication and logout are supplied by the existing genuine phone-OTP or
// passkey journey. Only the persisted language is prepared through the existing
// password preference service; no stored-session fixture stands in for issuance.
type referenceLocalePreferenceReadOnlyFixture struct {
	profile                               reference.LocalePreferenceReadProfile
	stored                                bool
	prepared, checked, checkedAfterLogout bool
}

func (f *referenceLocalePreferenceReadOnlyFixture) configure(t *testing.T, c *reference.StoreConfiguration) {
	t.Helper()
	if c.LocalePreferences == nil {
		t.Fatal("native saved-language reader requires the retained preference owner history")
	}
	c.LocalePreferenceReadOnly = &reference.LocalePreferenceReadOnlyConfiguration{Profile: f.profile}
	c.HTTPLocalePreferences = &reference.HTTPLocalePreferencesConfiguration{Get: true}
}

func (f *referenceLocalePreferenceReadOnlyFixture) prepare(t *testing.T, ctx context.Context, features reference.FeatureSet, user identity.UserID, password []*http.Cookie, proof string) {
	t.Helper()
	if len(password) != 1 || f.prepared {
		t.Fatal("locale fixture requires one original password session and one preparation")
	}
	if f.stored {
		csrf, err := session.ParseCSRFToken(proof)
		if err != nil {
			t.Fatal(err)
		}
		writer, err := features.LocalePreferences(i18npg.PreferenceCredentials{Bearer: authentication.NewBearerCredential(password[0].Value), CSRF: csrf})
		if err != nil {
			t.Fatal(err)
		}
		id, err := identity.NewCommandID()
		if err != nil {
			t.Fatal(err)
		}
		saved, err := writer.SetPreference(ctx, i18n.PreferenceCommand{Key: i18n.PreferenceKey{TenantID: otpTenant, SubjectID: user}, Locale: "fi", ConsentNoticeVersion: localePreferenceNotice, CommandID: id})
		if err != nil || saved.Locale != "fi" || saved.Version != 1 || saved.ConsentNoticeVersion != localePreferenceNotice {
			t.Fatal("prepare saved preference through the unchanged password owner", err)
		}
	}
	f.prepared = true
}

func (f *referenceLocalePreferenceReadOnlyFixture) prove(t *testing.T, ctx context.Context, client *http.Client, base string, cookies []*http.Cookie) func() {
	t.Helper()
	if !f.prepared || f.checked || len(cookies) != 1 {
		t.Fatal("native locale read requires the prepared preference and original issued cookie")
	}
	status := http.StatusNotFound
	if f.stored {
		status = http.StatusOK
	}
	f.request(t, ctx, client, base, cookies, "", status)
	f.request(t, ctx, client, base, nil, "", http.StatusForbidden)
	f.request(t, ctx, client, base, nil, cookies[0].Value, http.StatusBadRequest)
	duplicate := append(append([]*http.Cookie(nil), cookies...), cookies[0])
	f.request(t, ctx, client, base, duplicate, "", http.StatusBadRequest)
	f.checked = true
	return func() {
		f.request(t, ctx, client, base, cookies, "", http.StatusForbidden)
		f.checkedAfterLogout = true
	}
}

func (f *referenceLocalePreferenceReadOnlyFixture) provePhoneAndLogout(t *testing.T, ctx context.Context, client *http.Client, base, origin string, cookies []*http.Cookie, csrf string) {
	t.Helper()
	after := f.prove(t, ctx, client, base, cookies)
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/v1/session/signout", strings.NewReader(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Origin", origin)
	request.Header.Set("X-CSRF-Token", csrf)
	for _, cookie := range cookies {
		request.AddCookie(cookie)
	}
	response, err := client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	if err := response.Body.Close(); err != nil || response.StatusCode != http.StatusOK {
		t.Fatal("native OTP logout did not commit", err, response.StatusCode)
	}
	after()
}

func (f *referenceLocalePreferenceReadOnlyFixture) request(t *testing.T, ctx context.Context, client *http.Client, base string, cookies []*http.Cookie, bearer string, status int) {
	t.Helper()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/v1/i18n/preference", nil)
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Accept-Language", "en")
	if bearer != "" {
		request.Header.Set("Authorization", "Bearer "+bearer)
	}
	for _, cookie := range cookies {
		request.AddCookie(cookie)
	}
	// An advisory cookie and language header must not become a persisted value.
	request.AddCookie(&http.Cookie{Name: "__Host-language", Value: "en"})
	response, err := client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode != status || !strings.Contains(response.Header.Get("Cache-Control"), "no-store") || len(response.Cookies()) != 0 {
		t.Fatal("native saved-language HTTP status or custody changed", response.StatusCode)
	}
	var result map[string]string
	if err := json.NewDecoder(io.LimitReader(response.Body, 4096)).Decode(&result); err != nil {
		t.Fatal(err)
	}
	if status == http.StatusOK {
		if len(result) != 3 || result["locale"] != "fi" || result["version"] != "1" || result["noticeVersion"] != "7" {
			t.Fatal("native read changed the durable preference projection")
		}
	} else if status == http.StatusNotFound && result["error"] != "preference_absent" {
		t.Fatal("authoritative absence became a negotiated preference")
	}
}
