//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	authentication "github.com/faustbrian/go-authentication/v2"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/delivery"
	otphttp "github.com/faustbrian/go-identity/http/otp"
	"github.com/faustbrian/go-identity/i18n"
	i18npg "github.com/faustbrian/go-identity/i18n/postgres"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
)

const localizedEmailOTPMode = "otp-verification-localized-delivery"
const finnishVerificationCodePrefix = "Vahvistuskoodi: "

func TestReferencePostgresLocalizedEmailOTPDelivery(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, emailManagementResend: true, emailChangeCase: localizedEmailOTPMode,
		localePreferences: true,
	})
}

func configureReferenceLocalizedEmailOTP(c *reference.StoreConfiguration) {
	c.Email.OTPVerification.UseStoredLocale = true
	c.Email.OTPVerification.LocaleChain = []string{"en", "fi"}
	c.Delivery.Templates = append(c.Delivery.Templates, delivery.Template{
		ID: "email-otp-verification", Version: 1, Channel: delivery.ChannelEmail,
		Locale: "fi", Body: finnishVerificationCodePrefix + "{{.code}}", ContentType: "text/plain", MaxRenderedBytes: 128,
		RequiredVariables: []string{"code"}, VariableSchema: []delivery.VariableSchema{{Name: "code", Kind: "code", Sensitive: true}},
	})
}

func proveReferenceLocalizedEmailOTPDelivery(t *testing.T, ctx context.Context, features reference.FeatureSet, workers reference.WorkerSet, messages <-chan string, client *http.Client, base, origin string, c reference.StoreConfiguration, user identity.UserID, pending identity.IdentifierID, cookies []*http.Cookie, csrf string) {
	t.Helper()
	if len(cookies) != 1 {
		t.Fatal("expected the original password session cookie")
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
	original, err := sessions.Get(ctx, session.GetRequest{TenantID: otpTenant, Credential: credential})
	if err != nil || !original.Authenticated {
		t.Fatal("expected a signed-in user for verification", err)
	}
	binding, err := original.Session.Bindings()
	if err != nil || binding.UserID != user {
		t.Fatal("verification selected a different user", err)
	}
	synchronizer, err := session.ParseCSRFToken(csrf)
	if err != nil {
		t.Fatal(err)
	}
	preferences, err := features.LocalePreferences(i18npg.PreferenceCredentials{Bearer: authentication.NewBearerCredential(cookies[0].Value), CSRF: synchronizer})
	if err != nil {
		t.Fatal(err)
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
			t.Fatal("save delivery language", err)
		}
	}
	devices, err := session.NewBrowserDeviceCodec(*c.HTTPPreAuth.Device)
	if err != nil {
		t.Fatal(err)
	}
	device, err := devices.Issue(ctx, time.Now(), otpTenant, origin)
	if err != nil {
		t.Fatal(err)
	}
	deviceCookie, err := http.ParseSetCookie(device.CookieHeader())
	if err != nil {
		t.Fatal(err)
	}
	invoke := func(path string, input map[string]any, key string, want int) otphttp.EmailVerificationResponse {
		t.Helper()
		body, err := json.Marshal(input)
		if err != nil {
			t.Fatal(err)
		}
		defer clear(body)
		r, err := http.NewRequestWithContext(ctx, http.MethodPost, base+path, bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Origin", origin)
		r.Header.Set("X-CSRF-Token", csrf)
		if key != "" {
			r.Header.Set("Idempotency-Key", key)
		}
		r.AddCookie(cookies[0])
		r.AddCookie(deviceCookie)
		response, err := client.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		defer response.Body.Close()
		var out otphttp.EmailVerificationResponse
		if err := json.NewDecoder(io.LimitReader(response.Body, 16384)).Decode(&out); err != nil || response.StatusCode != want {
			t.Fatalf("ordinary verification endpoint %s returned %d, want %d", path, response.StatusCode, want)
		}
		return out
	}
	save("fi", 0)
	sendBody := map[string]any{"flowID": binding.SessionID, "addressID": pending, "addressVersion": 1}
	const key = "stored-language-verification"
	sent := invoke("/v1/otp/send", sendBody, key, http.StatusAccepted)
	if !sent.Accepted || sent.Verified || sent.CommandID == "" || sent.CommitOutcome != "committed" {
		t.Fatal("verification email was not accepted")
	}
	save("en", 1)
	replay := invoke("/v1/otp/send", sendBody, key, http.StatusAccepted)
	if !replay.Accepted || replay.Verified || replay.CommandID != sent.CommandID || replay.CommitOutcome != sent.CommitOutcome {
		t.Fatal("preference change replaced the original prepared send")
	}
	if result, err := workers.ProcessDeliveryOne(ctx, 0); err != nil || !result.Claimed {
		t.Fatal("send the captured verification email", err)
	}
	var code string
	select {
	case body := <-messages:
		var ok bool
		code, ok = strings.CutPrefix(body, finnishVerificationCodePrefix)
		if !ok || len(code) != 6 {
			t.Fatal("queued email did not keep its original Finnish template")
		}
	case <-ctx.Done():
		t.Fatal("expected verification delivery was not captured")
	}
	if result, err := workers.ProcessDeliveryOne(ctx, 0); err != nil || result.Claimed {
		t.Fatal("same-key retry queued another verification email", err)
	}
	verified := invoke("/v1/otp/email-verify", map[string]any{"flowID": binding.SessionID, "sendCommandID": sent.CommandID, "code": code}, "", http.StatusOK)
	if !verified.Verified || verified.AddressID != pending || verified.AddressVersion != 2 || verified.CommitOutcome != "committed" {
		t.Fatal("the code in the localized email did not verify the original pending address")
	}
}
