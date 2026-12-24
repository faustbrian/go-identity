//go:build integration

package postgres

import (
	"context"
	"encoding/base64"
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/i18n"
)

// preferenceSkewedClock is the application clock shifted from the host clock
// PostgreSQL shares in these tests.
type preferenceSkewedClock struct{ offset time.Duration }

func (c preferenceSkewedClock) Now() time.Time { return time.Now().Add(c.offset) }

// TestPreferenceSetAcrossClocks stamps the session on an application clock
// ahead of or behind PostgreSQL and sets a preference. The session was
// accepted on the application clock and is judged again on database time
// when the command applies. Within identity.MaximumStampLead the command
// commits; beyond it the command is refused.
func TestPreferenceSetAcrossClocks(t *testing.T) {
	for i, tc := range []struct {
		name      string
		offset    time.Duration
		committed bool
	}{
		// Two seconds is far beyond any host-to-database offset or runner
		// delay while staying well inside the bound, so a reverted site fails.
		{"database trailing the application by 2s", 2 * time.Second, true},
		{"database leading the application by 2s", -2 * time.Second, true},
		{"database trailing the application by 100ms", 100 * time.Millisecond, true},
		{"database leading the application by 100ms", -100 * time.Millisecond, true},
		{"application beyond the maximum lead", identity.MaximumStampLead + 2*time.Second, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, stop := context.WithTimeout(context.Background(), 45*time.Second)
			defer stop()
			app := preferenceSkewedClock{offset: tc.offset}
			preferenceNow = app.Now
			t.Cleanup(func() { preferenceNow = time.Now })
			pool, c, credentials := preferenceFixture(t, ctx)
			c.Clock, c.Session.Validation.Clock = app, app
			store, err := NewPreferenceStore(pool, c, credentials)
			if err != nil {
				t.Fatal(err)
			}
			var raw [16]byte
			raw[0] = byte(100 + i)
			command := i18n.PreferenceCommand{Key: i18n.PreferenceKey{TenantID: "locale-tenant", SubjectID: "locale-user"}, Locale: "fi", ConsentNoticeVersion: 7, CommandID: identity.CommandID(base64.RawURLEncoding.EncodeToString(raw[:]))}
			value, err := store.SetPreference(ctx, command)
			if tc.committed && (err != nil || value.Locale != "fi" || value.Version != 1) {
				t.Fatal("preference refused across clocks within the maximum stamp lead", tc.offset, err)
			}
			if !tc.committed && (err == nil || errors.Is(err, context.DeadlineExceeded)) {
				t.Fatal("preference beyond the maximum stamp lead was not refused", err)
			}
		})
	}
}
