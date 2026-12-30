package sessionhttp_test

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	identityhttp "github.com/faustbrian/go-identity/http"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
)

func localePreferenceNetwork() identityhttp.NetworkConfig {
	return identityhttp.NetworkConfig{Limits: identityhttp.Limits{MaximumHeaderBytes: 32768, MaximumURLBytes: 1024, MaximumBodyBytes: 1024, MaximumDecodedBytes: 1024, MaximumFields: 8, MaximumDepth: 3}, MaximumForwardedHops: 1, TenantHosts: []identityhttp.TenantHost{{Host: "tenant.example", TenantID: "tenant-a"}}}
}

func TestLocalePreferenceConstructionRefusesInvalidPolicy(t *testing.T) {
	native := &localePreferenceNative{t: t}
	get := func(change func(*sessionhttp.LocalePreferenceGetConfig)) error {
		c := sessionhttp.LocalePreferenceGetConfig{Network: localePreferenceNetwork(), OriginalCookieName: "__Host-identity_session", Native: native, MaximumDuration: time.Second}
		change(&c)
		op, err := sessionhttp.NewLocalePreferenceGetOperation(c)
		if op.Handler != nil {
			t.Fatal("refused read constructed a handler")
		}
		return err
	}
	set := func(change func(*sessionhttp.LocalePreferenceSetConfig)) error {
		c := sessionhttp.LocalePreferenceSetConfig{Network: localePreferenceNetwork(), TrustedOrigins: []identityhttp.Origin{"https://tenant.example"}, OriginalCookieName: "__Host-identity_session", Native: native, MaximumDuration: time.Second}
		change(&c)
		op, err := sessionhttp.NewLocalePreferenceSetOperation(c)
		if op.Handler != nil {
			t.Fatal("refused write constructed a handler")
		}
		return err
	}
	for name, err := range map[string]error{
		"read without native":        get(func(c *sessionhttp.LocalePreferenceGetConfig) { c.Native = nil }),
		"read without tenant hosts":  get(func(c *sessionhttp.LocalePreferenceGetConfig) { c.Network.TenantHosts = nil }),
		"write without native":       set(func(c *sessionhttp.LocalePreferenceSetConfig) { c.Native = nil }),
		"write without tenant hosts": set(func(c *sessionhttp.LocalePreferenceSetConfig) { c.Network.TenantHosts = nil }),
		"write with plaintext origin": set(func(c *sessionhttp.LocalePreferenceSetConfig) {
			c.TrustedOrigins = []identityhttp.Origin{"http://tenant.example"}
		}),
	} {
		if !errors.Is(err, identityhttp.ErrInvalidInput) {
			t.Errorf("%s: err=%v", name, err)
		}
	}
}

// A larger inherited body limit is capped at the preference's own 1 KiB, so a
// body over 1 KiB is refused even though the network allows it.
func TestLocalePreferenceCapsInheritedBodyLimits(t *testing.T) {
	n := &localePreferenceNative{t: t, result: sessionhttp.LocalePreferenceResult{Locale: "fi-FI", NoticeVersion: 9007199254740993, Version: 9007199254740995}}
	network := localePreferenceNetwork()
	network.Limits.MaximumBodyBytes, network.Limits.MaximumDecodedBytes = 1<<20, 1<<20
	op, err := sessionhttp.NewLocalePreferenceSetOperation(sessionhttp.LocalePreferenceSetConfig{Network: network, TrustedOrigins: []identityhttp.Origin{"https://tenant.example"}, OriginalCookieName: "__Host-identity_session", Native: n, MaximumDuration: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if w := serveLocalePreference(t, op.Handler, localePreferenceRequest(http.MethodPut)); w.Code != http.StatusOK || n.calls != 1 {
		t.Fatalf("capped write refused a small body: status=%d", w.Code)
	}
	r := localePreferenceRequest(http.MethodPut)
	body := localePreferenceBody[:len(localePreferenceBody)-1] + strings.Repeat(" ", 1100) + "}"
	r.Body, r.ContentLength = io.NopCloser(strings.NewReader(body)), int64(len(body))
	if w := serveLocalePreference(t, op.Handler, r); w.Code != http.StatusBadRequest || w.Body.String() != `{"error":"invalid_request"}`+"\n" || n.calls != 1 {
		t.Fatalf("capped write accepted an oversized body: status=%d body=%s", w.Code, w.Body.String())
	}
}

func TestLocalePreferenceRefusesEachRemainingStage(t *testing.T) {
	t.Run("read refused by native", func(t *testing.T) {
		n, h := localePreferenceFixture(t, http.MethodGet)
		n.err = sessionhttp.LocalePreferenceDeniedError{}
		if w := serveLocalePreference(t, h, localePreferenceRequest(http.MethodGet)); w.Code != http.StatusForbidden || w.Body.String() != `{"error":"denied"}`+"\n" || n.calls != 1 {
			t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
		}
	})
	for name, body := range map[string]string{
		"version with a letter":   strings.Replace(localePreferenceBody, `"9007199254740994"`, `"90071992547409a4"`, 1),
		"locale with a leading -": strings.Replace(localePreferenceBody, `"fi-FI"`, `"-fi"`, 1),
	} {
		t.Run(name, func(t *testing.T) {
			n, h := localePreferenceFixture(t, http.MethodPut)
			r := localePreferenceRequest(http.MethodPut)
			r.Body, r.ContentLength = io.NopCloser(strings.NewReader(body)), int64(len(body))
			if w := serveLocalePreference(t, h, r); w.Code != http.StatusBadRequest || w.Body.String() != `{"error":"invalid_request"}`+"\n" || n.calls != 0 {
				t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
			}
		})
	}
	// A write that ends after it decodes is refused before the native owner,
	// so nothing can have been written.
	t.Run("write ended after decoding", func(t *testing.T) {
		n, h := localePreferenceFixture(t, http.MethodPut)
		r := localePreferenceRequest(http.MethodPut)
		ctx, cancel := context.WithCancel(r.Context())
		defer cancel()
		steps := 0
		restore := sessionhttp.SetLocalePreferenceDecodedStep(func() { steps++; cancel() })
		defer restore()
		if w := serveLocalePreference(t, h, r.WithContext(ctx)); w.Code != http.StatusServiceUnavailable || w.Body.String() != `{"error":"unavailable"}`+"\n" || steps != 1 || n.calls != 0 {
			t.Fatalf("status=%d steps=%d calls=%d body=%s", w.Code, steps, n.calls, w.Body.String())
		}
	})
}
