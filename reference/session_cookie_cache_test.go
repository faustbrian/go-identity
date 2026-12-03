package reference

import (
	"net/http"
	"testing"

	"github.com/faustbrian/go-identity/password"
	passwordpg "github.com/faustbrian/go-identity/password/postgres"
	"github.com/faustbrian/go-identity/session"
)

func TestReferenceCompanionCookieSelectionIsExplicitAndPrimaryOwned(t *testing.T) {
	if got, err := composeHTTPCookieCache(StoreConfiguration{}, ReferenceDependencies{}, nil, session.CookiePolicy{}); err != nil || got != nil {
		t.Fatal("an unselected companion cache acquired dependencies")
	}
	config, _, primary, keys, reader := sessionCacheTestConfiguration(t)
	original, err := session.NewCookiePolicy(session.CookieConfig{Name: "__Host-session", SameSite: http.SameSiteStrictMode})
	if err != nil {
		t.Fatal("could not select the original fixture cookie")
	}
	companion, err := session.NewCookiePolicy(session.CookieConfig{Name: "__Host-companion", SameSite: http.SameSiteStrictMode})
	if err != nil {
		t.Fatal("could not select the fixture companion cookie")
	}
	selected := func() StoreConfiguration {
		return StoreConfiguration{
			Session:        &SessionConfiguration{},
			PasswordSignin: &PasswordSigninConfiguration{Native: passwordpg.SigninConfig{Transport: password.CookieSignin}},
			HTTPSession: &HTTPSessionConfiguration{Transport: session.CredentialCookie, CompanionCache: &HTTPSessionCookieCacheConfiguration{
				Cookie: companion, Codec: config.Codec, MaximumCookieBytes: 3800,
			}},
		}
	}
	deps := ReferenceDependencies{EnvelopeKeys: keys}
	c := selected()
	got, err := composeHTTPCookieCache(c, deps, primary, original)
	c.HTTPSession.CompanionCache.MaximumCookieBytes = 512
	if err != nil || got == nil || got.MaximumCookieBytes != 3800 || got.Cookie != companion || reader.calls != 0 {
		t.Fatal("companion cache did not freeze the native selection without IO")
	}
	for _, variant := range []struct {
		name   string
		change func(*StoreConfiguration)
	}{
		{"bearer", func(c *StoreConfiguration) { c.HTTPSession.Transport = session.CredentialBearer }},
		{"no password issuer", func(c *StoreConfiguration) { c.PasswordSignin = nil }},
		{"second cache", func(c *StoreConfiguration) { c.Session.Cache = &config }},
		{"refresh", func(c *StoreConfiguration) { c.HTTPSession.Refresh = &HTTPSessionRefreshConfiguration{} }},
		{"account selection", func(c *StoreConfiguration) { c.HTTPSession.AccountSelection = true }},
		{"guest reads", func(c *StoreConfiguration) { c.HTTPAnonymous = &HTTPAnonymousConfiguration{Read: true} }},
		{"original cookie collision", func(c *StoreConfiguration) { c.HTTPSession.CompanionCache.Cookie = original }},
	} {
		t.Run(variant.name, func(t *testing.T) {
			c := selected()
			variant.change(&c)
			if got, err := composeHTTPCookieCache(c, deps, primary, original); err == nil || got != nil || reader.calls != 0 {
				t.Fatal("incompatible companion selection was not rejected before IO")
			}
		})
	}
}
