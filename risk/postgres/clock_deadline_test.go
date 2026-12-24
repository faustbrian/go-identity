package postgres

import (
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
)

// preparedBy decides counter_admission.go (charge observed_at against
// prepared_at), velocity_journal.go (clock_timestamp() against PreparedAt) and
// captcha_original_cipher.go (issued_at against preparedAt). The application
// clock stamped the preparation time, so database time may trail it by
// identity.MaximumStampLead and no more.
func TestPreparedByOrdersApplicationPreparationWithinStampLead(t *testing.T) {
	prepared := time.Date(2026, 10, 6, 12, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name     string
		database time.Time
		want     bool
	}{
		{"database trails by 100ms", prepared.Add(-100 * time.Millisecond), true},
		{"database trails by the full lead", prepared.Add(-identity.MaximumStampLead), true},
		{"database trails beyond the lead", prepared.Add(-identity.MaximumStampLead - time.Nanosecond), false},
		{"database after preparation", prepared.Add(time.Millisecond), true},
		{"zero database time", time.Time{}, false},
	} {
		if got := preparedBy(tc.database, prepared); got != tc.want {
			t.Fatalf("%s: preparedBy=%v, want %v", tc.name, got, tc.want)
		}
	}
}
