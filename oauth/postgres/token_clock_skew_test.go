package postgres

import (
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
)

// The access-token input starts on the application clock and the refresh
// input on database time; each is judged on the other clock in its feature
// phase. Within identity.MaximumStampLead the input is current, beyond it not.
func TestProviderTokenInputsAcrossClocks(t *testing.T) {
	started := time.Date(2026, 12, 24, 0, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name  string
		judge time.Duration
		valid bool
	}{
		{"judging clock trails by 2s", -2 * time.Second, true},
		{"judging clock trails by 100ms", -100 * time.Millisecond, true},
		{"judging clock leads by 2s", 2 * time.Second, true},
		{"judging clock trails beyond the maximum stamp lead", -identity.MaximumStampLead - 3*time.Second, false},
		{"judging clock past the 20s window", 20 * time.Second, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			now := started.Add(tc.judge)
			access := providerAccessTokenInput{Started: started, ValidUntil: started.Add(20 * time.Second), ExpiresAt: started.Add(time.Hour)}
			if got := access.validAcross(now); got != tc.valid {
				t.Fatalf("access validAcross = %v, want %v", got, tc.valid)
			}
			refresh := providerRefreshInput{Started: started, ValidUntil: started.Add(20 * time.Second)}
			if got := refresh.validAcross(now); got != tc.valid {
				t.Fatalf("refresh validAcross = %v, want %v", got, tc.valid)
			}
		})
	}
}
