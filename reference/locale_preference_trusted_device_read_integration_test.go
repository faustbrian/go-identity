//go:build integration

package reference_test

import (
	"context"
	"net/http"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
)

func TestReferencePostgresTrustedDeviceSavedLocaleReadOnlyHTTPS(t *testing.T) {
	for _, stored := range []bool{false, true} {
		name := "absent"
		if stored {
			name = "saved"
		}
		t.Run(name, func(t *testing.T) {
			fixture := &referenceLocalePreferenceTrustedDeviceReadFixture{
				read: referenceLocalePreferenceReadOnlyFixture{profile: reference.LocalePreferenceReadTrustedDevice, stored: stored},
			}
			browser := &referenceTrustedDeviceUseHTTPSFixture{selected: true, afterSession: fixture.prove}
			device := &referenceTrustedDeviceUseFixture{browser: browser}
			proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
				postgresBaseline: true, localePreferences: true,
				mfaEnrollment: true, passwordMFA: true,
				passwordTOTPTrustedDevice:         &referencePasswordTOTPTrustedDeviceFixture{trustRequested: true},
				trustedDeviceUse:                  device,
				localePreferenceTrustedDeviceRead: fixture,
			}, true)
			if !fixture.configured || !fixture.read.prepared || !fixture.read.checked || !fixture.read.checkedAfterLogout || !browser.completed || !device.completed {
				t.Fatal("locale GET did not consume the genuine trusted-device session before and after logout")
			}
		})
	}
}

// The ordinary same-subject password session prepares the existing preference.
// Actual password/TOTP device issuance and later password/device signin supply
// the original cookie; no session row or authentication provenance is invented.
type referenceLocalePreferenceTrustedDeviceReadFixture struct {
	read       referenceLocalePreferenceReadOnlyFixture
	subject    identity.UserID
	configured bool
}

func (f *referenceLocalePreferenceTrustedDeviceReadFixture) configure(t *testing.T, c *reference.StoreConfiguration) {
	t.Helper()
	if f.configured || c.PasswordSignin == nil || c.PasswordSignin.TrustedDeviceUse == nil || c.Session == nil || c.HTTPSession == nil {
		t.Fatal("saved-language GET requires the explicitly selected native password/device issuer")
	}
	f.read.configure(t, c)
	f.configured = true
}

func (f *referenceLocalePreferenceTrustedDeviceReadFixture) prepare(t *testing.T, ctx context.Context, features reference.FeatureSet, client *http.Client, base string, password []*http.Cookie, proof string) {
	t.Helper()
	if !f.configured || f.subject != "" || len(password) != 1 {
		t.Fatal("trusted-device locale preparation requires one genuine password subject")
	}
	token, err := session.ParseToken(password[0].Value)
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
		t.Fatal("locale preparation lost the genuine ordinary password session", err)
	}
	bindings, err := original.Session.Bindings()
	if err != nil || bindings.TenantID != otpTenant || bindings.UserID == "" || bindings.Authentication.Kind != session.AuthenticationVerified || bindings.Authentication.Proof.Method != "password" {
		t.Fatal("locale preparation did not retain the original ordinary password authority", err)
	}
	f.read.prepare(t, ctx, features, bindings.UserID, password, proof)
	f.subject = bindings.UserID
	f.read.request(t, ctx, client, base, password, "", http.StatusForbidden)
}

func (f *referenceLocalePreferenceTrustedDeviceReadFixture) prove(t *testing.T, ctx context.Context, configuration *reference.StoreConfiguration, features reference.FeatureSet, client *http.Client, base string, issued referenceDeviceHTTPSResponse) func() {
	t.Helper()
	if !f.configured || !f.read.prepared || f.read.checked || f.subject == "" || configuration == nil || configuration.Session == nil || issued.signin.SessionID == "" {
		t.Fatal("saved-language GET requires the original native trusted-device session")
	}
	attributes, err := configuration.Session.Native.Cookie.DeletionAttributes()
	if err != nil {
		t.Fatal(err)
	}
	var cookies []*http.Cookie
	for _, cookie := range issued.response.Cookies() {
		if cookie.Name == attributes.Name {
			cookies = append(cookies, cookie)
		}
	}
	if len(cookies) != 1 || !cookies[0].Secure || !cookies[0].HttpOnly {
		t.Fatal("locale witness lost original trusted-device session cookie custody")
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
	request := session.GetRequest{TenantID: otpTenant, Credential: credential}
	original, err := sessions.Get(ctx, request)
	if err != nil || !original.Authenticated || original.ValidateAt(configuration.Session.Native.Execution.Clock.Now()) != nil {
		t.Fatal("locale witness did not receive the genuine active trusted-device session", err)
	}
	bindings, err := original.Session.Bindings()
	if err != nil || bindings.SessionID != issued.signin.SessionID || bindings.UserID != f.subject || bindings.TenantID != otpTenant || bindings.Authentication.Kind != session.AuthenticationTrustedDevice {
		t.Fatal("locale witness did not retain the exact issued trusted-device subject and session", err)
	}
	device, err := original.Session.TrustedDeviceAuthentication().Bindings()
	if err != nil || device.CommandID != issued.signin.CommandID {
		t.Fatal("locale witness lost original trusted-device completion provenance", err)
	}
	afterLogout := f.read.prove(t, ctx, client, base, cookies)
	return func() {
		if current, err := sessions.Get(ctx, request); err != nil || current.Authenticated {
			t.Fatal("original trusted-device session remained authenticated after real session logout", err)
		}
		afterLogout()
	}
}
