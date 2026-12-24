package postgres

import (
	"strings"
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

func TestMFAClockLeadIncompleteDetectsAStoppedMigration(t *testing.T) {
	marker := "identity.mfa-clock-lead.v1:" + oauthMFARecordConstraint + ":" + oauthMFAContinuationConstraint + ":a:b"
	for _, tc := range []struct {
		name       string
		comments   map[string]string
		incomplete bool
	}{
		{"before the clock lead", map[string]string{oauthMFARecordConstraint: "", oauthMFAContinuationConstraint: ""}, false},
		{"after expand", map[string]string{oauthMFARecordConstraint: "", oauthMFAContinuationConstraint: "", mfaClockLeadConstraint: marker, mfaClockLeadGuardConstraint: ""}, true},
		{"after cutover", map[string]string{mfaClockLeadConstraint: marker, mfaClockLeadContinuationConstraint: "", mfaClockLeadGuardConstraint: ""}, false},
		{"clock-lead record without a marker", map[string]string{mfaClockLeadConstraint: "", oauthMFAContinuationConstraint: ""}, false},
		{"predecessor continuation gone", map[string]string{mfaClockLeadConstraint: marker}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := mfaClockLeadIncompleteIn(tc.comments); got != tc.incomplete {
				t.Fatalf("incomplete=%v, want %v", got, tc.incomplete)
			}
		})
	}
}

// Readiness reads names and validation only; expression text and digests can
// change across PostgreSQL major versions.
func TestMFAClockLeadReadinessIgnoresExpressionText(t *testing.T) {
	for _, forbidden := range []string{"md5", "pg_get_expr", "pg_get_constraintdef", "obj_description", "conbin"} {
		if strings.Contains(mfaClockLeadReadinessSQL, forbidden) {
			t.Fatal("readiness compares expression text", forbidden)
		}
	}
	for _, want := range []string{"convalidated", "$2,$3,$4", ")=3"} {
		if !strings.Contains(mfaClockLeadReadinessSQL, want) {
			t.Fatal("readiness lost", want)
		}
	}
}
