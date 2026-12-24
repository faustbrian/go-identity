package anonymouspostgres

import (
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
)

// applicationSkews place the application clock relative to database time.
func applicationSkews() []struct {
	name     string
	ahead    time.Duration
	admitted bool
} {
	return []struct {
		name     string
		ahead    time.Duration
		admitted bool
	}{
		{"application leads the database by 2s", 2 * time.Second, true},
		{"application trails the database by 100ms", -100 * time.Millisecond, true},
		{"application leads beyond the maximum lead", identity.MaximumStampLead + time.Millisecond, false},
		{"application trails beyond the maximum lead", -identity.MaximumStampLead - time.Millisecond, false},
	}
}

// Deletion prepares on database time (PreparedAt) after an application read
// (Until), then judges both on both clocks.
func TestDeletionTimeJudgesEachStampAcrossClocks(t *testing.T) {
	db := time.Date(2026, 10, 3, 0, 0, 0, 0, time.UTC)
	for _, tc := range applicationSkews() {
		t.Run(tc.name, func(t *testing.T) {
			local := db.Add(tc.ahead)
			until := local.Add(20 * time.Second)
			if got := deletionTimeAdmitted(db, local, db, until); got != tc.admitted {
				t.Fatalf("admitted=%v, want %v", got, tc.admitted)
			}
		})
	}
}

// Upgrade stamps Started on database time and judges it on both clocks.
func TestUpgradeTimeJudgesTheDatabaseStampAcrossClocks(t *testing.T) {
	db := time.Date(2026, 10, 3, 0, 0, 0, 0, time.UTC)
	until := db.Add(20 * time.Second)
	for _, tc := range applicationSkews() {
		if tc.ahead > 0 {
			// A leading application clock never precedes a database stamp.
			continue
		}
		t.Run(tc.name, func(t *testing.T) {
			if got := upgradeTimeAdmitted(db, db.Add(tc.ahead), db, until); got != tc.admitted {
				t.Fatalf("admitted=%v, want %v", got, tc.admitted)
			}
		})
	}
}
