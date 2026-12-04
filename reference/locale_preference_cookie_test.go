package reference

import (
	"context"
	"crypto/rand"
	"net/http"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/i18n"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
)

type localeCookieTestClock struct{ value time.Time }

func (c *localeCookieTestClock) Now() time.Time { return c.value }

func TestLocaleCookieRetainsOriginalLifetimeAndNotice(t *testing.T) {
	const keyRef = "language-cookie"
	var material [32]byte
	if _, err := rand.Read(material[:]); err != nil {
		t.Fatal(err)
	}
	keys, err := keyring.New(map[string][]byte{keyRef: material[:]})
	clear(material[:])
	if err != nil {
		t.Fatal(err)
	}
	crypto, err := envelope.NewService(keys)
	if err != nil {
		t.Fatal(err)
	}
	config := LocalePreferenceCookieConfiguration{KeyReference: keyRef, Namespace: "reference-locale", MaximumAge: time.Minute}
	now := &localeCookieTestClock{value: time.Unix(1_800_000_000, 0).UTC()}
	makeCodec := func(notice uint64) *localePreferenceCookie {
		t.Helper()
		codec, err := newLocalePreferenceCookie(config, notice, []i18n.Locale{"en", "fi"}, now, crypto)
		if err != nil {
			t.Fatal(err)
		}
		return codec
	}
	const (
		tenant identity.TenantID   = "test-tenant"
		origin identityhttp.Origin = "https://example.test"
	)
	ctx := context.Background()
	current := makeCodec(7)
	if _, err := current.issue(ctx, tenant, origin, "fi", 6); err == nil {
		t.Fatal("stale notice should require a new user choice")
	}
	cookie, err := current.issue(ctx, tenant, origin, "fi", 7)
	if err != nil || !cookie.Secure || !cookie.HttpOnly || cookie.Domain != "" || cookie.Path != "/" ||
		cookie.SameSite != http.SameSiteLaxMode || !cookie.Expires.Equal(now.value.Add(time.Minute)) {
		t.Fatal("wrong original cookie attributes", err)
	}
	if got := current.read(ctx, tenant, origin, cookie.Value); got != "fi" {
		t.Fatal("did not read the originally selected language")
	}
	if got := makeCodec(8).read(ctx, tenant, origin, cookie.Value); got != "" {
		t.Fatal("new notice must not read old acceptance")
	}
	now.value = now.value.Add(time.Minute)
	if got := current.read(ctx, tenant, origin, cookie.Value); got != "" {
		t.Fatal("a read must not extend the original lifetime")
	}
	clearHint := LocaleCookieDeletion()
	if clearHint.Name != cookie.Name || clearHint.Path != cookie.Path || clearHint.Domain != "" ||
		clearHint.Value != "" || clearHint.MaxAge != -1 {
		t.Fatal("cookie deletion must target the original host attributes")
	}
}
