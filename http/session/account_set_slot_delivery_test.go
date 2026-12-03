package sessionhttp

import (
	"errors"
	"net/http"
	"reflect"
	"strconv"
	"testing"
	"time"

	authentication "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-identity/session"
)

func accountSetSlotDeliverySession(t *testing.T, choice session.RememberChoice, issuedAt, lastActivityAt time.Time) (session.Token, session.Session, session.DigestKey) {
	t.Helper()
	original, err := session.NewToken(32)
	if err != nil {
		t.Fatal(err)
	}
	key, err := session.NewDigestKey(1, make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	lookup, err := original.Digest(key, "tenant-a")
	if err != nil {
		t.Fatal(err)
	}
	binding := func(key string) session.AuthorityBinding {
		return session.AuthorityBinding{ScopeKey: key, Version: 1}
	}
	authority, err := session.NewAuthoritySnapshot(session.AuthoritySnapshotSpec{
		Global: binding("global"), Tenant: binding("tenant"), User: binding("user"),
		Identifier: binding("identifier"), Credential: binding("credential"),
		SessionFamily: binding("family"), Session: binding("session"), Authorization: binding("authorization"),
	})
	if err != nil {
		t.Fatal(err)
	}
	remember, err := session.ResolveRememberPolicy(choice, session.LifetimeConfig{
		Default: session.PersistentSession, AbsoluteTTL: time.Hour, IdleTTL: 30 * time.Minute,
		RefreshAfter: time.Minute, FreshFor: 15 * time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}
	admitted, err := session.NewSession(session.SessionSpec{
		SessionID: "session-a", FamilyID: "family-a", TenantID: "tenant-a", UserID: "user-a", Audience: "identity-service",
		Version: 1, FamilyVersion: 1, Remember: remember, Authority: authority, Lookup: lookup,
		IssuedAt: issuedAt, LastActivityAt: lastActivityAt,
		Authentication: session.AuthenticationMetadata{
			Kind: session.AuthenticationVerified, ProofVersion: 1, CredentialID: "password-a", CredentialVersion: 1,
			Proof: authentication.Proof{
				ID: "abcdefghijklmnopqrstuv", Tenant: "tenant-a", Subject: "user-a", Audience: "identity-service",
				Method: "password", Assurance: authentication.AssuranceSingleFactor, Purpose: "session-issue",
				IssuedAt: issuedAt.Add(-time.Minute), ExpiresAt: issuedAt.Add(time.Minute),
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return original, admitted, key
}

func TestRenderAccountSetSlotCookieKeepsExactOriginalCustodyAndRemember(t *testing.T) {
	at := time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC)
	for _, choice := range []session.RememberChoice{session.BrowserSession, session.PersistentSession} {
		for slot := uint8(1); slot <= 8; slot++ {
			t.Run(strconv.Itoa(int(choice))+"/"+strconv.Itoa(int(slot)), func(t *testing.T) {
				original, admitted, key := accountSetSlotDeliverySession(t, choice, at.Add(-7*time.Minute), at.Add(-3*time.Minute))
				before, err := admitted.Bindings()
				if err != nil {
					t.Fatal(err)
				}
				cookie, err := renderAccountSetSlotCookie(slot, original, admitted, at)
				if err != nil {
					t.Fatal(err)
				}
				if cookie.Name != "__Host-identity-account-slot-"+strconv.Itoa(int(slot)) ||
					cookie.Path != "/" || cookie.Domain != "" || !cookie.Secure || !cookie.HttpOnly ||
					cookie.SameSite != http.SameSiteStrictMode || cookie.Partitioned {
					t.Fatal("original custody did not retain the exact strict host-only slot")
				}
				projected, err := session.ParseToken(cookie.Value)
				if err != nil {
					t.Fatal("slot cookie did not contain a session bearer")
				}
				lookup, err := projected.Digest(key, "tenant-a")
				if err != nil || lookup != before.Lookup {
					t.Fatal("slot cookie replaced the original bearer")
				}
				if choice == session.BrowserSession {
					if cookie.MaxAge != 0 || !cookie.Expires.IsZero() {
						t.Fatal("browser-session custody was upgraded to persistence")
					}
				} else if cookie.MaxAge != int((53*time.Minute)/time.Second) || !cookie.Expires.Equal(before.IssuedAt.Add(time.Hour)) {
					t.Fatal("persistent custody renewed or shortened the original absolute lifetime")
				}
				after, err := admitted.Bindings()
				if err != nil || !reflect.DeepEqual(before, after) {
					t.Fatal("delivery changed the admitted session or resolved remember policy")
				}
				if _, err := original.Reveal(); !errors.Is(err, session.ErrTokenAlreadyRevealed) {
					t.Fatal("successful delivery did not consume the shared reveal permission")
				}
				second, err := renderAccountSetSlotCookie(slot, original, admitted, at)
				if !errors.Is(err, session.ErrTokenAlreadyRevealed) || !reflect.DeepEqual(second, http.Cookie{}) {
					t.Fatal("another delivery disclosed custody or returned partial attributes")
				}
			})
		}
	}
}

func TestRenderAccountSetSlotCookieDeniesBeforeRevealing(t *testing.T) {
	at := time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC)
	for _, scenario := range []struct {
		name        string
		slot        uint8
		issuedAt    time.Time
		activityAt  time.Time
		at          time.Time
		zeroSession bool
		wantError   error
	}{
		{name: "zero slot", slot: 0, at: at, wantError: session.ErrInvalidInput},
		{name: "slot above fixed range", slot: 9, at: at, wantError: session.ErrInvalidInput},
		{name: "maximum slot value", slot: 255, at: at, wantError: session.ErrInvalidInput},
		{name: "zero session", slot: 1, at: at, zeroSession: true, wantError: session.ErrInvalidSession},
		{name: "zero time", slot: 1, wantError: session.ErrInvalidTime},
		{name: "before issuance", slot: 1, at: at.Add(-8 * time.Minute), wantError: session.ErrInvalidTime},
		{name: "idle deadline", slot: 1, at: at.Add(27 * time.Minute), wantError: session.ErrExpired},
		{name: "absolute deadline", slot: 1, issuedAt: at.Add(-55 * time.Minute), activityAt: at.Add(-5 * time.Minute), at: at.Add(5 * time.Minute), wantError: session.ErrExpired},
		{name: "subsecond absolute remainder", slot: 1, issuedAt: at.Add(-55 * time.Minute), activityAt: at.Add(-5 * time.Minute), at: at.Add(5*time.Minute - time.Nanosecond), wantError: session.ErrExpired},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			issuedAt, activityAt := scenario.issuedAt, scenario.activityAt
			if issuedAt.IsZero() {
				issuedAt = at.Add(-7 * time.Minute)
				activityAt = at.Add(-3 * time.Minute)
			}
			original, admitted, _ := accountSetSlotDeliverySession(t, session.PersistentSession, issuedAt, activityAt)
			if scenario.zeroSession {
				admitted = session.Session{}
			}
			cookie, err := renderAccountSetSlotCookie(scenario.slot, original, admitted, scenario.at)
			if !errors.Is(err, scenario.wantError) || !reflect.DeepEqual(cookie, http.Cookie{}) {
				t.Fatal("invalid delivery did not return its safe error and an empty cookie")
			}
			if _, err := original.Reveal(); err != nil {
				t.Fatal("rejected delivery consumed the original reveal permission")
			}
		})
	}
}

func TestRenderAccountSetSlotCookieRejectsAbsentOriginalCustody(t *testing.T) {
	at := time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC)
	_, admitted, _ := accountSetSlotDeliverySession(t, session.BrowserSession, at.Add(-7*time.Minute), at.Add(-3*time.Minute))
	cookie, err := renderAccountSetSlotCookie(1, session.Token{}, admitted, at)
	if !errors.Is(err, session.ErrInvalidToken) || !reflect.DeepEqual(cookie, http.Cookie{}) {
		t.Fatal("missing original custody emitted a cookie or another credential")
	}
}
