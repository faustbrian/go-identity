package apikey

import "time"

// UsageObserver is an immutable sampling policy, not authentication or storage.
// The native owner may apply its decision only after authenticated success in
// the original Work. It never renews authority, validity, quota or a deadline.
// Zero is invalid; omit the selected observer to keep usage tracking disabled.
type UsageObserver struct{ minimumInterval time.Duration }

// NewUsageObserver selects a positive, microsecond-exact minimum write interval.
// The precision matches native PostgreSQL timestamps and duration bindings.
func NewUsageObserver(minimumInterval time.Duration) (UsageObserver, error) {
	if minimumInterval <= 0 || minimumInterval%time.Microsecond != 0 {
		return UsageObserver{}, ErrInvalid
	}
	return UsageObserver{minimumInterval: minimumInterval}, nil
}

// Validate rejects an absent or noncanonical selected policy.
func (o UsageObserver) Validate() error {
	_, err := NewUsageObserver(o.minimumInterval)
	return err
}

// MinimumInterval is the selected lower bound between persisted observations.
func (o UsageObserver) MinimumInterval() time.Duration { return o.minimumInterval }

// Observe returns the monotonic sampled timestamp and whether persistence is
// required. authenticatedAt is trusted original native success time, never a
// caller credential or proof. Omitted previous time means no recorded use.
// Replays, reverse clock offsets and uses within the interval retain previous.
func (o UsageObserver) Observe(previous, authenticatedAt time.Time) (time.Time, bool, error) {
	validTime := func(at time.Time) bool {
		u := at.UTC()
		return !u.IsZero() && u.Year() >= 1 && u.Year() <= 9999 && u.Nanosecond()%1000 == 0
	}
	if o.Validate() != nil || !validTime(authenticatedAt) || !previous.IsZero() && !validTime(previous) {
		return time.Time{}, false, ErrInvalid
	}
	previous, authenticatedAt = previous.UTC(), authenticatedAt.UTC()
	if previous.IsZero() {
		return authenticatedAt, true, nil
	}
	if authenticatedAt.Before(previous) || authenticatedAt.Sub(previous) < o.minimumInterval {
		return previous, false, nil
	}
	return authenticatedAt, true, nil
}
