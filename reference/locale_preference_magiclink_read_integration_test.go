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

func TestReferencePostgresMagicLinkSavedLocaleReadOnlyHTTPS(t *testing.T) {
	for _, stored := range []bool{false, true} {
		name := "absent"
		if stored {
			name = "saved"
		}
		t.Run(name, func(t *testing.T) {
			fixture := &referenceLocalePreferenceMagicLinkReadFixture{
				read: referenceLocalePreferenceReadOnlyFixture{profile: reference.LocalePreferenceReadMagicLink, stored: stored},
			}
			proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
				postgresBaseline: true, localePreferences: true, localePreferenceMagicLinkRead: fixture,
			}, false, true)
			if !fixture.configured || !fixture.read.prepared || !fixture.read.checked || !fixture.read.checkedAfterLogout {
				t.Fatal("locale GET did not consume the genuine magic-link session before and after logout")
			}
		})
	}
}

// Registration supplies the real user and original password preference writer.
// The retained MagicLink journey delivers and consumes its original grant and
// performs logout; this fixture neither issues nor inserts a session.
type referenceLocalePreferenceMagicLinkReadFixture struct {
	read       referenceLocalePreferenceReadOnlyFixture
	subject    identity.UserID
	configured bool
}

func (f *referenceLocalePreferenceMagicLinkReadFixture) configure(t *testing.T, c *reference.StoreConfiguration) {
	t.Helper()
	if f.configured || c.MagicLink == nil || c.MagicLink.Consume == nil || c.MagicLink.TOTP != nil {
		t.Fatal("saved-language GET requires the explicitly selected single-factor magic-link issuer")
	}
	f.read.configure(t, c)
	f.configured = true
}

func (f *referenceLocalePreferenceMagicLinkReadFixture) prepare(t *testing.T, ctx context.Context, features reference.FeatureSet, user identity.UserID, password []*http.Cookie, proof string, client *http.Client, base string) {
	t.Helper()
	if !f.configured || f.subject != "" || user == "" {
		t.Fatal("magic-link locale preparation requires one genuine password subject")
	}
	f.read.prepare(t, ctx, features, user, password, proof)
	f.subject = user
	f.read.request(t, ctx, client, base, password, "", http.StatusForbidden)
}

func (f *referenceLocalePreferenceMagicLinkReadFixture) prove(t *testing.T, ctx context.Context, stores liveStores, features reference.FeatureSet, client *http.Client, base string, cookies []*http.Cookie, sessionID string) func() {
	t.Helper()
	c := stores.config
	if !f.configured || !f.read.prepared || f.read.checked || f.subject == "" || c.Session == nil ||
		c.MagicLink == nil || c.MagicLink.Consume == nil || c.MagicLink.TOTP != nil || len(cookies) != 1 ||
		!cookies[0].Secure || !cookies[0].HttpOnly || sessionID == "" {
		t.Fatal("saved-language GET requires the original native single-factor magic-link cookie")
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
	if err != nil || !original.Authenticated || original.ValidateAt(c.Session.Native.Execution.Clock.Now()) != nil {
		t.Fatal("locale witness did not receive the genuine active magic-link session", err)
	}
	bindings, err := original.Session.Bindings()
	if err != nil || bindings.SessionID != sessionID || bindings.UserID != f.subject ||
		bindings.TenantID != otpTenant || bindings.Authentication.Kind != session.AuthenticationMagicLink {
		t.Fatal("locale witness did not retain the exact issued magic-link subject and session", err)
	}
	if _, err := original.Session.MagicLinkAuthentication().Bindings(); err != nil {
		t.Fatal("locale witness lost original verified-email grant provenance", err)
	}
	status := http.StatusNotFound
	if f.read.stored {
		status = http.StatusOK
	}
	f.read.request(t, ctx, client, base, cookies, "", status)
	f.read.request(t, ctx, client, base, nil, "", http.StatusForbidden)
	f.read.checked = true
	return func() {
		if current, err := sessions.Get(ctx, request); err != nil || current.Authenticated {
			t.Fatal("original magic-link session remained authenticated after real logout", err)
		}
		f.read.request(t, ctx, client, base, cookies, "", http.StatusForbidden)
		f.read.checkedAfterLogout = true
	}
}
