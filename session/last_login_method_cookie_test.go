package session_test

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

func lastLoginCookieConfig(t testing.TB) session.LastLoginMethodCookieConfig {
	t.Helper()
	key, err := session.NewLastLoginMethodKey(1, []byte(strings.Repeat("a", 32)))
	if err != nil {
		t.Fatal(err)
	}
	cookie, err := session.NewCookiePolicy(session.CookieConfig{Name: "__Host-identity_last_method", SameSite: http.SameSiteLaxMode})
	if err != nil {
		t.Fatal(err)
	}
	return session.LastLoginMethodCookieConfig{
		Namespace: "identity.test", NoticeVersion: "login-hint.en.1", Keys: []session.LastLoginMethodKey{key},
		ActiveVersion: 1, Methods: []session.LoginMethodID{"password", "oidc.example-idp"}, Cookie: cookie,
	}
}

func TestLastLoginMethodCookieBoundDisplayHint(t *testing.T) {
	ctx := t.Context()
	now := time.Date(2026, 12, 2, 12, 0, 0, 500, time.UTC)
	c := lastLoginCookieConfig(t)
	codec, err := session.NewLastLoginMethodCookieCodec(c)
	if err != nil {
		t.Fatal(err)
	}
	c.Methods[1] = "changed"
	c.Keys[0] = session.LastLoginMethodKey{}
	const origin = "https://identity.test"
	issued, err := codec.Issue(ctx, now, "tenant-1", origin, "oidc.example-idp")
	if err != nil || issued.Name != "__Host-identity_last_method" || !issued.Secure || !issued.HttpOnly || issued.Domain != "" || issued.Path != "/" || issued.SameSite != http.SameSiteLaxMode || !issued.Expires.Equal(now.Truncate(time.Second).Add(90*24*time.Hour)) {
		t.Fatal("issued cookie did not preserve the selected host-only privacy policy", err)
	}
	if method, err := codec.Read(ctx, now, "tenant-1", origin, issued.Value); err != nil || method != "oidc.example-idp" {
		t.Fatal("issued configured method did not read back", err)
	}
	if method, err := codec.Read(ctx, issued.Expires.Add(-time.Nanosecond), "tenant-1", origin, issued.Value); err != nil || method != "oidc.example-idp" {
		t.Fatal("original exclusive window shortened", err)
	}
	altered := "A" + issued.Value[1:]
	if altered == issued.Value {
		altered = "B" + issued.Value[1:]
	}
	for _, v := range []struct{ tenant, origin, wire string }{
		{"tenant-2", origin, issued.Value}, {"tenant-1", "https://other.test", issued.Value},
		{"tenant-1", origin, altered}, {"tenant-1", origin, issued.Value + "="},
		{"tenant-1", origin, strings.Repeat("a", 4096)},
	} {
		if method, err := codec.Read(ctx, now, identity.TenantID(v.tenant), v.origin, v.wire); method != "" || err != session.ErrLastLoginMethodUnavailable {
			t.Fatal("invalid hint did not return uniform unavailability")
		}
	}
	for _, at := range []time.Time{now.Truncate(time.Second).Add(-time.Nanosecond), issued.Expires} {
		if method, err := codec.Read(ctx, at, "tenant-1", origin, issued.Value); method != "" || err != session.ErrLastLoginMethodUnavailable {
			t.Fatal("hint read outside the original window")
		}
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if got, err := codec.Issue(canceled, now, "tenant-1", origin, "password"); err != session.ErrLastLoginMethodUnavailable || got.Value != "" {
		t.Fatal("canceled issue left a hint")
	}
	cleared, err := codec.ClearAttributes()
	if err != nil || cleared.Name != issued.Name || cleared.Domain != issued.Domain || cleared.Path != issued.Path || cleared.SameSite != issued.SameSite || cleared.Secure != issued.Secure || cleared.HttpOnly != issued.HttpOnly || cleared.Value != "" || cleared.MaxAge >= 0 {
		t.Fatal("clear did not delete the exact cookie scope", err)
	}
}

func TestLastLoginMethodCookieSelectionAndRotation(t *testing.T) {
	ctx := t.Context()
	now := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
	const origin = "https://identity.test"
	c := lastLoginCookieConfig(t)
	codec, err := session.NewLastLoginMethodCookieCodec(c)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := codec.Issue(ctx, now, "tenant-1", origin, "unselected"); err != session.ErrLastLoginMethodUnavailable {
		t.Fatal("unconfigured method accepted")
	}
	issued, err := codec.Issue(ctx, now, "tenant-1", origin, "password")
	if err != nil {
		t.Fatal(err)
	}
	secondary, err := session.NewLastLoginMethodKey(2, []byte(strings.Repeat("b", 32)))
	if err != nil {
		t.Fatal(err)
	}
	c.Keys, c.ActiveVersion = append(c.Keys, secondary), 2
	rotated, err := session.NewLastLoginMethodCookieCodec(c)
	if err != nil {
		t.Fatal(err)
	}
	if method, err := rotated.Read(ctx, now, "tenant-1", origin, issued.Value); err != nil || method != "password" {
		t.Fatal("retained key did not resolve old hint", err)
	}
	for _, mutate := range []func(*session.LastLoginMethodCookieConfig){
		func(c *session.LastLoginMethodCookieConfig) { c.Keys = c.Keys[1:] },
		func(c *session.LastLoginMethodCookieConfig) { c.NoticeVersion = "login-hint.en.2" },
		func(c *session.LastLoginMethodCookieConfig) { c.Methods = c.Methods[1:] },
		func(c *session.LastLoginMethodCookieConfig) { c.Retention = 24 * time.Hour },
	} {
		next := c
		mutate(&next)
		selected, err := session.NewLastLoginMethodCookieCodec(next)
		if err != nil {
			t.Fatal(err)
		}
		if method, err := selected.Read(ctx, now, "tenant-1", origin, issued.Value); method != "" || err != session.ErrLastLoginMethodUnavailable {
			t.Fatal("withdrawn key, notice, method or retention remained usable")
		}
	}
	c.NoticeVersion = ""
	if _, err := session.NewLastLoginMethodCookieCodec(c); err != session.ErrInvalidPolicy {
		t.Fatal("missing selected notice enabled tracking")
	}
}

func FuzzLastLoginMethodCookieRead(f *testing.F) {
	codec, err := session.NewLastLoginMethodCookieCodec(lastLoginCookieConfig(f))
	if err != nil {
		f.Fatal(err)
	}
	now := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
	const origin = "https://identity.test"
	cookie, err := codec.Issue(f.Context(), now, "tenant-1", origin, "password")
	if err != nil {
		f.Fatal(err)
	}
	f.Add(cookie.Value)
	f.Add("")
	f.Add(cookie.Value + "\n")
	f.Add(strings.Repeat("a", 157))
	f.Fuzz(func(t *testing.T, wire string) {
		method, err := codec.Read(t.Context(), now, "tenant-1", origin, wire)
		if wire == cookie.Value {
			if err != nil || method != "password" {
				t.Fatal("original valid hint rejected")
			}
			return
		}
		if err != session.ErrLastLoginMethodUnavailable || method != "" {
			t.Fatal("non-original input produced a hint")
		}
	})
}
