package postgres

import (
	"testing"
	"time"

	"github.com/faustbrian/go-identity/session"
)

func TestPrivacyDownloadIssueWindowUsesShortestOriginalDeadline(t *testing.T) {
	second := time.Date(2026, 12, 3, 14, 53, 0, 0, time.UTC)
	now := second.Add(900 * time.Millisecond)
	for _, test := range []struct {
		name                             string
		created, artifactEnd, sessionEnd time.Time
		maximum                          time.Duration
		stale                            bool
		wantEnd                          time.Time
	}{
		{name: "configured TTL", created: second.Add(-time.Second), artifactEnd: second.Add(time.Hour), sessionEnd: second.Add(time.Hour), maximum: 3 * time.Minute, wantEnd: second.Add(3 * time.Minute)},
		{name: "artifact expiry", created: second, artifactEnd: second.Add(3500 * time.Millisecond), sessionEnd: second.Add(time.Hour), maximum: time.Minute, wantEnd: second.Add(3 * time.Second)},
		{name: "session expiry", created: second, artifactEnd: second.Add(time.Hour), sessionEnd: second.Add(2200 * time.Millisecond), maximum: time.Minute, wantEnd: second.Add(2 * time.Second)},
		{name: "too recent to floor issue time", created: second.Add(time.Microsecond), artifactEnd: second.Add(time.Hour), sessionEnd: second.Add(time.Hour), maximum: time.Minute},
		{name: "subsecond remaining", created: second, artifactEnd: second.Add(950 * time.Millisecond), sessionEnd: second.Add(time.Hour), maximum: time.Minute},
		{name: "already dead session", created: second, artifactEnd: second.Add(time.Hour), sessionEnd: now, maximum: time.Minute},
		{name: "not fresh", created: second, artifactEnd: second.Add(time.Hour), sessionEnd: second.Add(time.Hour), maximum: time.Minute, stale: true},
		{name: "excessive TTL", created: second, artifactEnd: second.Add(time.Hour), sessionEnd: second.Add(time.Hour), maximum: 5*time.Minute + time.Second},
	} {
		t.Run(test.name, func(t *testing.T) {
			issued, expires, err := privacyDownloadIssueWindow(now, session.Lifetime{Fresh: !test.stale, ExpiresAt: test.sessionEnd}, test.created, test.artifactEnd, test.maximum)
			if test.wantEnd.IsZero() {
				if err == nil || !issued.IsZero() || !expires.IsZero() {
					t.Fatal("denied input returned an issuance window")
				}
				return
			}
			if err != nil || issued != second || expires != test.wantEnd {
				t.Fatalf("window = %v to %v, %v; want %v to %v", issued, expires, err, second, test.wantEnd)
			}
		})
	}
}
