//go:build integration

package reference_test

import (
	"context"
	"net/http"
	"strings"
	"testing"

	authentication "github.com/faustbrian/go-authentication/v2"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/delivery"
	"github.com/faustbrian/go-identity/i18n"
	i18npg "github.com/faustbrian/go-identity/i18n/postgres"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
)

type phoneVerificationLocaleFixture struct {
	storedLocale string
	eligible     bool
}

func TestReferencePostgresPhoneVerificationStoredLocale(t *testing.T) {
	for _, test := range []struct {
		name, storedLocale string
		eligible           bool
	}{
		{name: "Finnish is frozen before delivery", storedLocale: "fi", eligible: true},
		{name: "missing preference uses configured default", eligible: true},
		{name: "unsupported preference uses configured default", storedLocale: "fi"},
	} {
		t.Run(test.name, func(t *testing.T) {
			proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
				postgresBaseline: true, phoneEnrollment: true, localePreferences: true,
				phoneVerificationLocale: &phoneVerificationLocaleFixture{storedLocale: test.storedLocale, eligible: test.eligible},
			}, true)
		})
	}
}

func (f *phoneVerificationLocaleFixture) configure(c *reference.StoreConfiguration) {
	f.configureIssuance(c, &c.Phone.Issuance)
}

func (f *phoneVerificationLocaleFixture) configureIssuance(c *reference.StoreConfiguration, issuance *reference.PhoneIssuanceConfiguration) {
	issuance.UseStoredLocale = true
	if !f.eligible {
		return
	}
	issuance.LocaleChain = []string{"en", "fi"}
	c.Delivery.Templates = append(c.Delivery.Templates, delivery.Template{
		ID: issuance.TemplateID, Version: uint64(issuance.TemplateVersion), Channel: delivery.ChannelSMS,
		Locale: "fi", Body: finnishVerificationCodePrefix + "{{.code}}", ContentType: "text/plain", MaxRenderedBytes: 128,
		RequiredVariables: []string{"code"}, VariableSchema: []delivery.VariableSchema{{Name: "code", Kind: "code", Sensitive: true}},
	})
}

func (f *phoneVerificationLocaleFixture) save(t *testing.T, ctx context.Context, features reference.FeatureSet, user identity.UserID, cookies []*http.Cookie, csrf, locale string, version uint64) {
	t.Helper()
	if len(cookies) != 1 || cookies[0] == nil {
		t.Fatal("phone language requires a genuine signed-in session")
	}
	synchronizer, err := session.ParseCSRFToken(csrf)
	if err != nil {
		t.Fatal(err)
	}
	preferences, err := features.LocalePreferences(i18npg.PreferenceCredentials{Bearer: authentication.NewBearerCredential(cookies[0].Value), CSRF: synchronizer})
	if err != nil {
		t.Fatal(err)
	}
	id, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	key := i18n.PreferenceKey{TenantID: otpTenant, SubjectID: user}
	saved, err := preferences.SetPreference(ctx, i18n.PreferenceCommand{Key: key, ExpectedVersion: version, Locale: locale, ConsentNoticeVersion: localePreferenceNotice, CommandID: id})
	if err != nil || saved.Locale != locale || saved.Version != version+1 {
		t.Fatal("save authenticated phone verification language", err)
	}
	loaded, err := preferences.GetPreference(ctx, key)
	if err != nil || loaded != saved {
		t.Fatal("phone verification language was not durably changed", err)
	}
}

func (f *phoneVerificationLocaleFixture) beforeSend(t *testing.T, ctx context.Context, features reference.FeatureSet, user identity.UserID, cookies []*http.Cookie, csrf string) {
	t.Helper()
	if f.storedLocale != "" {
		f.save(t, ctx, features, user, cookies, csrf, f.storedLocale, 0)
	}
}

func (f *phoneVerificationLocaleFixture) beforeDelivery(t *testing.T, ctx context.Context, features reference.FeatureSet, user identity.UserID, fresh func(...string) ([]*http.Cookie, string), readSession func([]*http.Cookie) bool) {
	t.Helper()
	// Attaching the pending phone may advance the identifier epoch. A real new
	// password session changes the preference without renewing original flow custody.
	cookies, csrf := fresh()
	if !readSession(cookies) {
		t.Fatal("phone language update lacks a current genuine session")
	}
	version := uint64(0)
	if f.storedLocale != "" {
		version = 1
	}
	f.save(t, ctx, features, user, cookies, csrf, "en", version)
}

func (f *phoneVerificationLocaleFixture) code(t *testing.T, body string) string {
	t.Helper()
	if f.storedLocale != "fi" || !f.eligible {
		if len(body) != 6 {
			t.Fatal("phone verification did not use its configured default template")
		}
		return body
	}
	code, ok := strings.CutPrefix(body, finnishVerificationCodePrefix)
	if !ok || len(code) != 6 {
		t.Fatal("queued phone verification did not retain the original Finnish SMS")
	}
	return code
}
