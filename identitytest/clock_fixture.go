package identitytest

import (
	"reflect"
	"testing"
	"time"

	"github.com/faustbrian/go-clock/manual"
	identity "github.com/faustbrian/go-identity"
)

// NewClockFixture creates an independently owned manual clock at start, including
// time.Time{}. The owner must be a live test; nil owners return InvalidInputError.
// Test cleanup closes the clock and releases its timers, callbacks and sleepers.
// Callers may close it sooner. Each call creates a separate concurrency-safe
// clock, with no background goroutine or global state.
//
// Inject the returned clock into the public service's Clock configuration and
// use go-clock/clocktest.Advance for deterministic advancement and completion.
// This does not replace wall time, context deadlines or clocks in another process.
func NewClockFixture(owner testing.TB, start time.Time) (*manual.Clock, error) {
	if !testing.Testing() || owner == nil || (reflect.ValueOf(owner).Kind() == reflect.Pointer && reflect.ValueOf(owner).IsNil()) {
		return nil, identity.InvalidInputError{Field: "owner"}
	}
	owner.Helper()
	fixture, err := manual.New(start)
	if err != nil {
		return nil, err
	}
	owner.Cleanup(func() { _ = fixture.Close() })
	return fixture, nil
}
