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

const finnishMFAOTPEnrollmentCodePrefix = "MFA-käyttöönottokoodi: "
const finnishMFAOTPSMSEnrollmentCodePrefix = "MFA-tekstiviestikoodi: "

type referenceMFAOTPEnrollmentLocaleFixture struct {
	useStoredLocale bool
	sms             bool
}

func TestReferencePostgresOTPEnrollmentStoredLocale(t *testing.T) {
	for _, profile := range []struct {
		name            string
		useStoredLocale bool
	}{
		{name: "selected keeps original Finnish", useStoredLocale: true},
		{name: "unselected ignores stored Finnish"},
	} {
		t.Run(profile.name, func(t *testing.T) {
			proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
				postgresBaseline: true, localePreferences: true,
				mfaOTPEnrollment: true, mfaOTPEnrollmentOnly: true,
				mfaOTPEnrollmentLocale: &referenceMFAOTPEnrollmentLocaleFixture{useStoredLocale: profile.useStoredLocale},
			}, true)
		})
	}
}

func TestReferencePostgresOTPEnrollmentSMSStoredLocale(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, localePreferences: true, phoneEnrollment: true,
		mfaOTPEnrollment: true, mfaOTPEnrollmentOnly: true,
		mfaOTPEnrollmentLocale: &referenceMFAOTPEnrollmentLocaleFixture{useStoredLocale: true, sms: true},
	}, true)
}

func (f *referenceMFAOTPEnrollmentLocaleFixture) configure(t *testing.T, c *reference.StoreConfiguration) {
	t.Helper()
	if c.MFAOTPEnrollment == nil {
		t.Fatal("stored enrollment language requires the selected pending OTP owner")
	}
	enrollment := c.MFAOTPEnrollment
	enrollment.UseStoredLocale = f.useStoredLocale
	enrollment.LocaleChain = []string{"en", "fi"}
	template := delivery.Template{
		ID: enrollment.TemplateID, Version: uint64(enrollment.TemplateVersion), Channel: delivery.ChannelEmail,
		Locale: "fi", Subject: "Vahvista MFA-käyttöönotto", Body: finnishMFAOTPEnrollmentCodePrefix + "{{.code}}",
		ContentType: "text/plain", MaxRenderedBytes: 128,
		RequiredVariables: []string{"code"}, VariableSchema: []delivery.VariableSchema{{Name: "code", Kind: "code", Sensitive: true}},
	}
	if f.sms {
		template.Channel, template.Subject = delivery.ChannelSMS, ""
		template.Body = finnishMFAOTPSMSEnrollmentCodePrefix + "{{.code}}"
		fallback := template
		fallback.Locale, fallback.Body = "en", "{{.code}}"
		c.Delivery.Templates = append(c.Delivery.Templates, fallback)
	}
	c.Delivery.Templates = append(c.Delivery.Templates, template)
}

type mfaOTPEnrollmentSMSSender struct{ delivery.Sender }

func (s mfaOTPEnrollmentSMSSender) Send(ctx context.Context, attempt delivery.Attempt) (delivery.DeliveryResult, error) {
	if strings.HasPrefix(attempt.Body, finnishMFAOTPSMSEnrollmentCodePrefix) &&
		(attempt.Channel != delivery.ChannelSMS || attempt.Recipient != "+12025550123" || attempt.Subject != "") {
		return delivery.DeliveryResult{}, delivery.ErrInvalidInput
	}
	return s.Sender.Send(ctx, attempt)
}

func (f *referenceMFAOTPEnrollmentLocaleFixture) proveVerifiedPhone(t *testing.T, ctx context.Context, stores liveStores, features reference.FeatureSet, workers reference.WorkerSet, client *http.Client, base, origin string, user identity.UserID, fresh func(...string) ([]*http.Cookie, string), messages <-chan string) {
	t.Helper()
	var id identity.IdentifierID
	err := stores.pool.Raw().QueryRow(ctx, `SELECT identifier_id FROM identity.identifiers
WHERE tenant_id=$1 AND user_id=$2 AND kind='phone' AND verified`, otpTenant, string(user)).Scan(&id)
	if err != nil || id == "" {
		t.Fatal("phone verification did not provide the existing verified recipient", err)
	}
	// Attaching the phone invalidates the prior password session. Only a new
	// genuine password session may authorize enrollment for the verified phone.
	cookies, csrf := fresh()
	proveReferenceMFAOTPEnrollment(t, ctx, stores, features, workers, client, base, origin, cookies, csrf, messages, delivery.ChannelSMS, id, nil)
}

func (f *referenceMFAOTPEnrollmentLocaleFixture) beforeSend(t *testing.T, ctx context.Context, features reference.FeatureSet, user identity.UserID, cookies []*http.Cookie, csrf string) {
	t.Helper()
	f.savePreference(t, ctx, features, user, cookies, csrf, "fi", 0)
}

func (f *referenceMFAOTPEnrollmentLocaleFixture) beforeDelivery(t *testing.T, ctx context.Context, features reference.FeatureSet, user identity.UserID, cookies []*http.Cookie, csrf string) {
	t.Helper()
	f.savePreference(t, ctx, features, user, cookies, csrf, "en", 1)
}

func (*referenceMFAOTPEnrollmentLocaleFixture) savePreference(t *testing.T, ctx context.Context, features reference.FeatureSet, user identity.UserID, cookies []*http.Cookie, csrf, locale string, version uint64) {
	t.Helper()
	if len(cookies) != 1 || cookies[0] == nil {
		t.Fatal("enrollment language requires a genuine signed-in session")
	}
	synchronizer, err := session.ParseCSRFToken(csrf)
	if err != nil {
		t.Fatal(err)
	}
	credentials := i18npg.PreferenceCredentials{Bearer: authentication.NewBearerCredential(cookies[0].Value), CSRF: synchronizer}
	preferences, err := features.LocalePreferences(credentials)
	if err != nil {
		t.Fatal("bind authenticated enrollment language preferences", err)
	}
	command, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	key := i18n.PreferenceKey{TenantID: otpTenant, SubjectID: user}
	saved, err := preferences.SetPreference(ctx, i18n.PreferenceCommand{
		Key: key, ExpectedVersion: version, Locale: locale,
		ConsentNoticeVersion: localePreferenceNotice, CommandID: command,
	})
	if err != nil || saved.Locale != locale || saved.Version != version+1 || saved.ConsentNoticeVersion != localePreferenceNotice {
		t.Fatal("save authenticated enrollment language", err)
	}
	reader, err := features.LocalePreferences(credentials)
	if err != nil {
		t.Fatal("reopen authenticated enrollment language preferences", err)
	}
	loaded, err := reader.GetPreference(ctx, key)
	if err != nil || loaded != saved {
		t.Fatal("enrollment language was not durably saved", err)
	}
}

func (f *referenceMFAOTPEnrollmentLocaleFixture) code(t *testing.T, body string) string {
	t.Helper()
	code := body
	if f.useStoredLocale {
		prefix := finnishMFAOTPEnrollmentCodePrefix
		if f.sms {
			prefix = finnishMFAOTPSMSEnrollmentCodePrefix
		}
		var localized bool
		code, localized = strings.CutPrefix(body, prefix)
		if !localized {
			t.Fatal("queued enrollment delivery did not retain the original Finnish template")
		}
	}
	if len(code) != 6 {
		t.Fatal("queued enrollment delivery did not match its selected template")
	}
	for _, digit := range code {
		if digit < '0' || digit > '9' {
			t.Fatal("localized enrollment delivery did not contain its numeric OTP")
		}
	}
	return code
}
