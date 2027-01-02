package identity_test

import (
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
)

func TestDeadlineInstantJudgesAtTheLatestBoundedStamp(t *testing.T) {
	database := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name   string
		stamps []time.Time
		want   time.Time
		err    error
	}{
		{"no stamps", nil, database, nil},
		{"stamps before database time", []time.Time{database.Add(-time.Minute), database.Add(-time.Second)}, database, nil},
		{"stamp ahead within the lead", []time.Time{database.Add(-time.Minute), database.Add(100 * time.Millisecond)}, database.Add(100 * time.Millisecond), nil},
		{"stamp exactly at the lead", []time.Time{database.Add(identity.MaximumStampLead)}, database.Add(identity.MaximumStampLead), nil},
		{"stamp beyond the lead", []time.Time{database.Add(time.Millisecond), database.Add(identity.MaximumStampLead + time.Nanosecond)}, time.Time{}, identity.ErrStampAhead},
		{"zero stamp", []time.Time{{}}, time.Time{}, identity.ErrInvalidDeadlineTime},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := identity.DeadlineInstant(database, tc.stamps...)
			if !errors.Is(err, tc.err) || !got.Equal(tc.want) {
				t.Fatalf("DeadlineInstant = %v, %v; want %v, %v", got, err, tc.want, tc.err)
			}
			// Callers rely on this: an admitted instant is never before
			// database time or any stamp, such as a session's IssuedAt.
			for _, stamp := range append([]time.Time{database}, tc.stamps...) {
				if err == nil && got.Before(stamp) {
					t.Fatalf("DeadlineInstant = %v is before %v", got, stamp)
				}
			}
		})
	}
	if _, err := identity.DeadlineInstant(time.Time{}); !errors.Is(err, identity.ErrInvalidDeadlineTime) {
		t.Fatal("zero database time admitted", err)
	}
}
