package postgres

import (
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
)

// Started is database time and auth_time is the provider's clock, so the
// phase, first-password use and lookup admit an auth_time up to
// identity.MaximumStampLead before Started and refuse anything earlier.
func TestReauthenticationStartOrderAdmitsTheStampLead(t *testing.T) {
	started := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name          string
		authenticated time.Time
		before        bool
	}{
		{"after the start", started.Add(time.Second), false},
		{"at the start", started, false},
		{"2s before the start", started.Add(-2 * time.Second), false},
		{"at the maximum stamp lead", started.Add(-identity.MaximumStampLead), false},
		{"just past the maximum stamp lead", started.Add(-identity.MaximumStampLead - time.Nanosecond), true},
		{"beyond the maximum stamp lead", started.Add(-identity.MaximumStampLead - 3*time.Second), true},
		{"zero", time.Time{}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := reauthenticatedBeforeStart(tc.authenticated, started); got != tc.before {
				t.Fatalf("before=%v, want %v", got, tc.before)
			}
		})
	}
}
