package session_test

import (
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/faustbrian/go-identity/session"
)

// A time inside year 9999 only in its own zone is year 10000 in UTC, where
// cookie dates are written. Every cookie builder refuses it instead of
// writing a five-digit-year Expires.
func TestCookieBuildersRefuseTimesOutsideUTCYears(t *testing.T) {
	now := time.Date(9999, 12, 31, 23, 0, 0, 0, time.FixedZone("west", -5*3600))
	expires := now.Add(30 * time.Minute)
	if now.Year() != 9999 || expires.Year() != 9999 || now.UTC().Year() != 10000 {
		t.Fatal("fixture does not straddle the UTC year boundary")
	}
	cookie, err := session.NewCookiePolicy(session.CookieConfig{Name: "__Host-identity_session", SameSite: http.SameSiteLaxMode})
	if err != nil {
		t.Fatal(err)
	}
	remember, err := session.NewRememberPolicy(session.RememberPolicySpec{Choice: session.PersistentSession, AbsoluteTTL: time.Hour, IdleTTL: time.Hour, RefreshAfter: 30 * time.Minute, FreshFor: 15 * time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	frontchannel, err := session.NewFrontchannelCookiePolicy("/v1/oauth/callback/form-post")
	if err != nil {
		t.Fatal(err)
	}
	for name, build := range map[string]func() (http.Cookie, error){
		"session":        func() (http.Cookie, error) { return cookie.Attributes(remember, now, expires) },
		"trusted device": func() (http.Cookie, error) { return session.TrustedDeviceCookieAttributes(now, expires) },
		"frontchannel":   func() (http.Cookie, error) { return frontchannel.Attributes(now, expires.Add(-25*time.Minute)) },
	} {
		t.Run(name, func(t *testing.T) {
			got, err := build()
			if !errors.Is(err, session.ErrInvalidTime) || got.String() != "" {
				t.Fatalf("err=%v cookie=%q", err, got.String())
			}
		})
	}
}
