package session_test

import (
	"errors"
	"net/http"
	"reflect"
	"testing"
	"time"

	"github.com/faustbrian/go-identity/session"
)

func TestTrustedDeviceCookieUsesFixedCredentialFreeHostScope(t *testing.T) {
	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	originalExpiresAt := now.Add(30 * 24 * time.Hour)
	cookie, err := session.TrustedDeviceCookieAttributes(now, originalExpiresAt)
	if err != nil {
		t.Fatal(err)
	}
	want := http.Cookie{
		Name: "__Host-identity_trusted_device", Path: "/", Secure: true,
		HttpOnly: true, SameSite: http.SameSiteLaxMode,
		MaxAge: 30 * 24 * 60 * 60, Expires: originalExpiresAt,
	}
	if !reflect.DeepEqual(cookie, want) {
		t.Fatalf("trusted-device attributes changed fixed host scope or credential-free transport: got %#v", cookie)
	}
	if err := cookie.Valid(); err != nil {
		t.Fatalf("trusted-device attributes are not a valid standard-library cookie: %v", err)
	}
}

func TestTrustedDeviceCookieFloorsRemainingLifetimeWithoutSessionCap(t *testing.T) {
	now := time.Date(2026, 12, 12, 12, 0, 0, 500, time.FixedZone("test", 2*60*60))
	for _, test := range []struct {
		name      string
		remaining time.Duration
		seconds   int
	}{
		{name: "ninety day ceiling", remaining: 90 * 24 * time.Hour, seconds: 90 * 24 * 60 * 60},
		{name: "fraction below ceiling", remaining: 90*24*time.Hour - time.Nanosecond, seconds: 90*24*60*60 - 1},
		{name: "beyond ordinary session cap", remaining: 8 * 24 * time.Hour, seconds: 8 * 24 * 60 * 60},
		{name: "one second", remaining: time.Second, seconds: 1},
		{name: "fraction above second", remaining: time.Second + 999*time.Millisecond, seconds: 1},
	} {
		t.Run(test.name, func(t *testing.T) {
			originalExpiresAt := now.Add(test.remaining)
			cookie, err := session.TrustedDeviceCookieAttributes(now, originalExpiresAt)
			if err != nil {
				t.Fatal(err)
			}
			wantExpires := now.Add(time.Duration(test.seconds) * time.Second).UTC()
			if cookie.MaxAge != test.seconds || !cookie.Expires.Equal(wantExpires) || cookie.Expires.After(originalExpiresAt) || cookie.Expires.Location() != time.UTC {
				t.Fatalf("cookie did not floor the original remaining lifetime: MaxAge=%d Expires=%s", cookie.MaxAge, cookie.Expires)
			}
		})
	}
}

func TestTrustedDeviceCookieRetainsOriginalDeadlineOnReissue(t *testing.T) {
	issuedAt := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	originalExpiresAt := issuedAt.Add(30 * 24 * time.Hour)
	reissuedAt := issuedAt.Add(5*24*time.Hour + 400*time.Millisecond)
	cookie, err := session.TrustedDeviceCookieAttributes(reissuedAt, originalExpiresAt)
	if err != nil {
		t.Fatal(err)
	}
	if cookie.MaxAge != 25*24*60*60-1 || cookie.Expires.After(originalExpiresAt) {
		t.Fatal("reissue renewed the original trusted-device lifetime")
	}
	repeated, err := session.TrustedDeviceCookieAttributes(reissuedAt, originalExpiresAt)
	if err != nil || !reflect.DeepEqual(repeated, cookie) {
		t.Fatal("repeated attribute calculation changed the original trusted-device lifetime", err)
	}
	expired, err := session.TrustedDeviceCookieAttributes(originalExpiresAt, originalExpiresAt)
	if !errors.Is(err, session.ErrExpired) || !reflect.DeepEqual(expired, http.Cookie{}) {
		t.Fatal("reissue at the original deadline renewed the trusted-device cookie", err)
	}
}

func TestTrustedDeviceCookieRejectsInvalidOrExpiredTimesWithoutAttributes(t *testing.T) {
	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	for _, test := range []struct {
		name    string
		now     time.Time
		expires time.Time
		wantErr error
	}{
		{name: "zero now", expires: now.Add(time.Minute), wantErr: session.ErrInvalidTime},
		{name: "zero expiry", now: now, wantErr: session.ErrInvalidTime},
		{name: "now before supported year", now: time.Date(0, 1, 1, 0, 0, 0, 0, time.UTC), expires: now, wantErr: session.ErrInvalidTime},
		{name: "expiry after supported year", now: now, expires: time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC), wantErr: session.ErrInvalidTime},
		{name: "over ninety day ceiling", now: now, expires: now.Add(90*24*time.Hour + time.Nanosecond), wantErr: session.ErrInvalidTime},
		{name: "expired", now: now, expires: now.Add(-time.Second), wantErr: session.ErrExpired},
		{name: "at expiry", now: now, expires: now, wantErr: session.ErrExpired},
		{name: "less than one second", now: now, expires: now.Add(time.Second - time.Nanosecond), wantErr: session.ErrExpired},
	} {
		t.Run(test.name, func(t *testing.T) {
			cookie, err := session.TrustedDeviceCookieAttributes(test.now, test.expires)
			if !errors.Is(err, test.wantErr) || !reflect.DeepEqual(cookie, http.Cookie{}) {
				t.Fatalf("invalid timeline returned usable cookie attributes: cookie=%#v error=%v", cookie, err)
			}
		})
	}
}

func TestTrustedDeviceCookieDeletionPreservesExactCredentialFreeHostScope(t *testing.T) {
	deleted := session.TrustedDeviceCookieDeletionAttributes()
	want := http.Cookie{
		Name: "__Host-identity_trusted_device", Path: "/", Secure: true,
		HttpOnly: true, SameSite: http.SameSiteLaxMode,
		MaxAge: -1, Expires: time.Unix(1, 0).UTC(),
	}
	if !reflect.DeepEqual(deleted, want) {
		t.Fatalf("deletion changed the fixed host scope or retained credentials: got %#v", deleted)
	}
	deleted.Name = "caller-mutated"
	if !reflect.DeepEqual(session.TrustedDeviceCookieDeletionAttributes(), want) {
		t.Fatal("caller mutation changed subsequent trusted-device deletion attributes")
	}
}
