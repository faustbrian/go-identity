package postgres

import (
	"testing"

	identity "github.com/faustbrian/go-identity"
)

func TestMFAClockLeadRevertedDetectsTheReplacedPair(t *testing.T) {
	relaxed := "x " + mfaClockLeadClauses(identity.MaximumStampLead)[0][1] + " y"
	for _, tc := range []struct {
		name     string
		checks   map[string]string
		reverted bool
	}{
		{"OAuth MFA pair before the clock lead", map[string]string{oauthMFARecordConstraint: "strict", oauthMFAContinuationConstraint: "c"}, false},
		{"clock-lead pair", map[string]string{mfaClockLeadConstraint: relaxed, mfaClockLeadContinuationConstraint: "c"}, false},
		{"OAuth MFA reinstalled after the clock lead", map[string]string{oauthMFARecordConstraint: relaxed, oauthMFAContinuationConstraint: "c"}, true},
		{"clock-lead record without its continuation", map[string]string{mfaClockLeadConstraint: relaxed, oauthMFAContinuationConstraint: "c"}, true},
		{"clock-lead continuation without its record", map[string]string{oauthMFARecordConstraint: "strict", mfaClockLeadContinuationConstraint: "c"}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := mfaClockLeadRevertedIn(tc.checks); got != tc.reverted {
				t.Fatalf("reverted=%v, want %v", got, tc.reverted)
			}
		})
	}
	for _, clause := range mfaClockLeadClauses(identity.MaximumStampLead) {
		if !mfaClockLeadRevertedIn(map[string]string{oauthMFARecordConstraint: clause[1], oauthMFAContinuationConstraint: "c"}) {
			t.Fatal("relaxed clause not recognised", clause[1])
		}
	}
}
