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

const (
	localizedEmailGetEn = "This email address is unavailable."
	localizedEmailGetFi = "Sähköpostiosoite ei ole käytettävissä."
)

func TestReferencePostgresLocalizedEmailGet(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, emailChangeCase: "queries-get-http",
		localePreferences: true, localeEmailDenial: true,
	})
}

func configureReferenceLocalizedEmailGet(t *testing.T, c *reference.StoreConfiguration) {
	t.Helper()
	c.HTTPEmailAddresses.LocalizeGetDenial = true
	const id = "identity.email.address-get.denied"
	cfg := c.LocalePreferences
	if err := reference.RegisterEmailAddressGetDenial(cfg.Registry); err != nil {
		t.Fatal(err)
	}
	cfg.Catalogs[0].Messages = append(cfg.Catalogs[0].Messages, i18n.Message{ID: id, Template: localizedEmailGetEn})
	cfg.Catalogs[1].Messages = append(cfg.Catalogs[1].Messages, i18n.Message{ID: id, Template: localizedEmailGetFi})
}

func assertReferenceLocalizedEmailGetDocument(t *testing.T, raw []byte) {
	t.Helper()
	var wire struct {
		Paths map[string]struct {
			Get struct {
				Responses map[string]struct {
					Headers map[string]json.RawMessage
					Content map[string]struct {
						Schema struct {
							Properties map[string]json.RawMessage
						}
					}
				}
			}
		}
	}
	if err := json.Unmarshal(raw, &wire); err != nil {
		t.Fatal(err)
	}
	denial := wire.Paths["/v1/email/address-get"].Get.Responses["403"]
	properties := denial.Content["application/json"].Schema.Properties
	if properties["error"] == nil || properties["message"] == nil || denial.Headers["Content-Language"] == nil {
		t.Fatal("configured 403 display fields were not advertised by Reference")
	}
}

func proveReferenceLocalizedEmailGet(t *testing.T, ctx context.Context, features reference.FeatureSet, client *http.Client, base string, user identity.UserID, cookies []*http.Cookie, csrf string) {
	t.Helper()
	read := func(withCookie bool, wantLanguage, wantMessage string) {
		t.Helper()
		r, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/v1/email/address-get?addressID=missing-address", nil)
		if err != nil {
			t.Fatal(err)
		}
		r.Header.Set("Accept-Language", "en")
		if withCookie {
			for _, cookie := range cookies {
				r.AddCookie(cookie)
			}
		}
		res, err := client.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		var wire map[string]string
		if err := json.NewDecoder(io.LimitReader(res.Body, 16384)).Decode(&wire); err != nil {
			t.Fatal(err)
		}
		if res.StatusCode != http.StatusForbidden || wire["error"] != "denied" || wire["message"] != wantMessage ||
			res.Header.Get("Content-Language") != wantLanguage || res.Header.Get("Cache-Control") != "no-store" {
			t.Fatalf("want same denial with language %q, got status %d and language %q", wantLanguage, res.StatusCode, res.Header.Get("Content-Language"))
		}
		if wantLanguage == "" && len(wire) != 1 {
			t.Fatal("signed-out denial exposed a localized field")
		}
		if wantLanguage != "" && (len(wire) != 2 || !strings.Contains(strings.Join(res.Header.Values("Vary"), ","), "Accept-Language")) {
			t.Fatal("localized denial fields or metadata differ from contract")
		}
	}
	read(true, "en", localizedEmailGetEn)
	if len(cookies) != 1 {
		t.Fatal("expected the original password session cookie")
	}
	proof, err := session.ParseCSRFToken(csrf)
	if err != nil {
		t.Fatal(err)
	}
	prefs, err := features.LocalePreferences(i18npg.PreferenceCredentials{Bearer: authentication.NewBearerCredential(cookies[0].Value), CSRF: proof})
	if err != nil {
		t.Fatal(err)
	}
	id, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	key := i18n.PreferenceKey{TenantID: otpTenant, SubjectID: user}
	if _, err := prefs.SetPreference(ctx, i18n.PreferenceCommand{Key: key, Locale: "fi", ConsentNoticeVersion: localePreferenceNotice, CommandID: id}); err != nil {
		t.Fatal("save Finnish", err)
	}
	read(true, "fi", localizedEmailGetFi)
	read(false, "", "")
}
