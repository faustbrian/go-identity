package risk_test

import (
	"context"
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/risk"
)

// TestVelocityRecoveryReplaysPreparationAheadOfRecording replays a journal
// row whose application-clock prepared_at leads its database recorded_at,
// as VelocityAttemptClockLeadMigrationSource admits, after a restart; a row
// leading by more than identity.MaximumStampLead stays refused.
func TestVelocityRecoveryReplaysPreparationAheadOfRecording(t *testing.T) {
	for _, tc := range []struct {
		name     string
		lead     time.Duration
		replayed bool
	}{
		{"prepared 2s ahead", 2 * time.Second, true},
		{"prepared at the lead", identity.MaximumStampLead, true},
		{"prepared beyond the lead", identity.MaximumStampLead + 3*time.Second, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			journal, _, native, verifier := risk.NewVelocityRecoveryAuthorities()
			lb, hb := recoveryFacts()
			hb.PreparedAt = hb.RecordedAt.Add(tc.lead)
			lease, err := journal.Lease(lb, func(context.Context) error { return nil })
			if err != nil {
				t.Fatal(err)
			}
			history, err := journal.History(lease, hb)
			if !tc.replayed {
				if !errors.Is(err, risk.ErrInvalidVelocityRecovery) {
					t.Fatal("history beyond the stamp lead was admitted", err)
				}
				return
			}
			if err != nil {
				t.Fatal("history within the stamp lead was refused", err)
			}
			ack, err := native.Acknowledge(context.Background(), lease, history)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := verifier.Applied(context.Background(), lease, ack); err != nil {
				t.Fatal("replay within the stamp lead was refused", err)
			}
		})
	}
}
