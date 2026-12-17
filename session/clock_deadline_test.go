package session_test

import (
	"errors"
	"testing"
	"time"

	"github.com/faustbrian/go-identity/session"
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
		{"stamp exactly at the lead", []time.Time{database.Add(session.MaximumStampLead)}, database.Add(session.MaximumStampLead), nil},
		{"stamp beyond the lead", []time.Time{database.Add(time.Millisecond), database.Add(session.MaximumStampLead + time.Nanosecond)}, time.Time{}, session.ErrStampAhead},
		{"zero stamp", []time.Time{{}}, time.Time{}, session.ErrInvalidTime},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := session.DeadlineInstant(database, tc.stamps...)
			if !errors.Is(err, tc.err) || !got.Equal(tc.want) {
				t.Fatalf("DeadlineInstant = %v, %v; want %v, %v", got, err, tc.want, tc.err)
			}
		})
	}
	if _, err := session.DeadlineInstant(time.Time{}); !errors.Is(err, session.ErrInvalidTime) {
		t.Fatal("zero database time admitted", err)
	}
}
