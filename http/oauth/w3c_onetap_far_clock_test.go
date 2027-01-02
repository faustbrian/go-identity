package oauthhttp_test

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-identity/session"
)

// w3cFarClockDevice issues a device that is still current one minute before
// a native expiry would leave JSON's four-digit year range.
func w3cFarClockDevice(t *testing.T, config session.BrowserDeviceConfig, now time.Time) *http.Cookie {
	t.Helper()
	devices, err := session.NewBrowserDeviceCodec(config)
	if err != nil {
		t.Fatal(err)
	}
	device, err := devices.Issue(t.Context(), now.Add(-59*time.Minute), "tenant", "https://app.example")
	if err != nil {
		t.Fatal(err)
	}
	issued := &http.Response{Header: http.Header{"Set-Cookie": {device.CookieHeader()}}}
	return issued.Cookies()[0]
}

var w3cFarNow = time.Date(9999, 12, 31, 23, 57, 0, 0, time.UTC)

// A fresh native expiry past 9999-12-31 cannot be encoded as JSON; the
// projection is withheld and the flow bearer stays unrevealed.
func TestW3COneTapStartWithholdsAnUnencodableExpiry(t *testing.T) {
	c, p, _, _, _ := oneTapStartFixture(t)
	cookie := w3cFarClockDevice(t, c.Device, w3cFarNow)
	c.Now = func() time.Time { return w3cFarNow }
	p.result.ExpiresAt = w3cFarNow.Add(5 * time.Minute)
	p.result.Cookie.Expires = p.result.ExpiresAt
	w := serveOneTapStart(t, c, oneTapStartRequest(oneTapPromptBody, cookie))
	w3cRequireError(t, w, http.StatusServiceUnavailable, "unavailable")
	if p.calls != 1 || strings.Contains(w.Body.String(), "nonce") {
		t.Fatal("unencodable projection was not the refusing result")
	}
	if _, err := p.result.Token.Reveal(); err != nil {
		t.Fatal("withheld projection consumed the native flow bearer")
	}
}

func TestW3COneTapRedirectStartWithholdsAnUnencodableExpiry(t *testing.T) {
	c, p, _, _, _ := oneTapRedirectStartFixture(t)
	cookie := w3cFarClockDevice(t, c.Device, w3cFarNow)
	c.Now = func() time.Time { return w3cFarNow }
	p.result.Projection.IssuedAt, p.result.Projection.ExpiresAt = w3cFarNow, w3cFarNow.Add(5*time.Minute)
	p.result.Cookie.Expires = p.result.Projection.ExpiresAt
	w := serveOneTapRedirectStart(t, c, oneTapStartRequest(oneTapButtonBody, cookie))
	w3cRequireError(t, w, http.StatusServiceUnavailable, "unavailable")
	if p.calls != 1 || strings.Contains(w.Body.String(), "nonce") {
		t.Fatal("unencodable projection was not the refusing result")
	}
	if _, err := p.result.Token.Reveal(); err != nil {
		t.Fatal("withheld projection consumed the native flow bearer")
	}
}
