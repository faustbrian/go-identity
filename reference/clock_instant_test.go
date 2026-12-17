package reference

import (
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
)

const beyondLead = identity.MaximumStampLead + time.Second

// TestContinuationInstantJudgesStampsAcrossClocks covers the MFA sign-in
// steps (TOTP and recovery check, OTP send, OTP completion and trusted-device
// browser checks): the step reads database time while the continuation and
// pre-auth flow are stamped on the application clock, and the admission
// checks read application time against database-stamped continuations.
func TestContinuationInstantJudgesStampsAcrossClocks(t *testing.T) {
	stamped := time.Date(2026, 10, 12, 12, 0, 0, 0, time.UTC)
	expires, primary := stamped.Add(time.Minute), stamped.Add(2*time.Minute)
	for name, other := range map[string]time.Time{"continuation only": stamped, "with pre-auth flow": stamped.Add(-time.Second)} {
		t.Run(name, func(t *testing.T) {
			at, ok := continuationInstant(stamped.Add(-100*time.Millisecond), stamped, expires, primary, other)
			if !ok || !at.Equal(stamped) {
				t.Fatal("clock trailing the continuation stamp by 100ms denied", at)
			}
			if _, ok := continuationInstant(stamped.Add(-beyondLead), stamped, expires, primary, other); ok {
				t.Fatal("stamp beyond the maximum lead admitted")
			}
			if _, ok := continuationInstant(expires, stamped, expires, primary, other); ok {
				t.Fatal("expired continuation admitted")
			}
			if _, ok := continuationInstant(stamped, stamped, primary, expires, other); !ok {
				t.Fatal("current continuation denied")
			}
			if _, ok := continuationInstant(expires, stamped, primary, expires, other); ok {
				t.Fatal("expired primary proof admitted")
			}
		})
	}
	// A database-stamped second stamp (native OTP send) leading an
	// application now by 100ms is admitted, and beyond the lead refused.
	if _, ok := continuationInstant(stamped, stamped, expires, primary, stamped.Add(100*time.Millisecond)); !ok {
		t.Fatal("native send stamp leading by 100ms denied")
	}
	if _, ok := continuationInstant(stamped, stamped, expires, primary, stamped.Add(beyondLead)); ok {
		t.Fatal("native send stamp beyond the maximum lead admitted")
	}
}

// TestPreAuthInstantJudgesFlowOnTheStampingClock covers the TOTP and
// recovery-code browser check, which reads database time against a pre-auth
// flow stamped on the application clock.
func TestPreAuthInstantJudgesFlowOnTheStampingClock(t *testing.T) {
	issued := time.Date(2026, 10, 12, 12, 0, 0, 0, time.UTC)
	if at, ok := preAuthInstant(issued.Add(-100*time.Millisecond), issued); !ok || !at.Equal(issued) {
		t.Fatal("database clock trailing the flow stamp by 100ms denied", at)
	}
	if _, ok := preAuthInstant(issued.Add(-beyondLead), issued); ok {
		t.Fatal("flow stamp beyond the maximum lead admitted")
	}
	if at, ok := preAuthInstant(issued.Add(time.Minute), issued); !ok || !at.Equal(issued.Add(time.Minute)) {
		t.Fatal("later database time not used for the flow expiry")
	}
}
