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

const localizedEmailOTPChangeMode = "otp-change-reference-https-localized-delivery"
const finnishEmailChangeCodePrefix = "Sähköpostin vaihtokoodi: "

func TestReferencePostgresLocalizedEmailOTPChangeHTTPS(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, emailManagementChange: true, emailChangeCase: localizedEmailOTPChangeMode,
		localePreferences: true,
	})
}

func configureReferenceLocalizedEmailOTPChange(c *reference.StoreConfiguration) {
	c.Email.OTPChange.UseStoredLocale = true
	c.Email.OTPChange.LocaleChain = []string{"en", "fi"}
	c.Delivery.Templates = append(c.Delivery.Templates, delivery.Template{
		ID: "email-otp-change", Version: 1, Channel: delivery.ChannelEmail,
		Locale: "fi", Body: finnishEmailChangeCodePrefix + "{{.code}}", ContentType: "text/plain", MaxRenderedBytes: 128,
		RequiredVariables: []string{"code"}, VariableSchema: []delivery.VariableSchema{{Name: "code", Kind: "code", Sensitive: true}},
	})
}

func prepareReferenceLocalizedEmailOTPChange(t *testing.T, ctx context.Context, features reference.FeatureSet, user identity.UserID, cookies []*http.Cookie, csrf string) func() {
	t.Helper()
	var bearer string
	for _, cookie := range cookies {
		if cookie.Name == "__Host-session" {
			bearer = cookie.Value
		}
	}
	if bearer == "" {
		t.Fatal("expected the current email-change session cookie")
	}
	synchronizer, err := session.ParseCSRFToken(csrf)
	if err != nil {
		t.Fatal(err)
	}
	preferences, err := features.LocalePreferences(i18npg.PreferenceCredentials{Bearer: authentication.NewBearerCredential(bearer), CSRF: synchronizer})
	if err != nil {
		t.Fatal("bind email-change language preferences", err)
	}
	save := func(locale string, version uint64) {
		t.Helper()
		id, err := identity.NewCommandID()
		if err != nil {
			t.Fatal(err)
		}
		key := i18n.PreferenceKey{TenantID: otpTenant, SubjectID: user}
		saved, err := preferences.SetPreference(ctx, i18n.PreferenceCommand{Key: key, ExpectedVersion: version, Locale: locale, ConsentNoticeVersion: localePreferenceNotice, CommandID: id})
		if err != nil || saved.Locale != locale || saved.Version != version+1 {
			t.Fatal("save email-change delivery language", err)
		}
	}
	save("fi", 0)
	return func() { save("en", 1) }
}

func referenceLocalizedEmailOTPChangeCode(t *testing.T, body string) string {
	t.Helper()
	code, ok := strings.CutPrefix(body, finnishEmailChangeCodePrefix)
	if !ok || len(code) != 6 {
		t.Fatal("queued email change did not keep its original Finnish template")
	}
	for _, digit := range code {
		if digit < '0' || digit > '9' {
			t.Fatal("localized email change did not contain its numeric OTP")
		}
	}
	return code
}
