package mfapostgres

import (
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
)

// Each not-before check compares a time with the clock that stamped it. These
// tests put database time 100ms behind an application stamp (admitted),
// beyond identity.MaximumStampLead (denied), and at the deadline (denied).

func TestContinuationChecksTrailApplicationIssuedAt(t *testing.T) {
	continuation := continuationFixture(t)
	c, _ := continuation.Bindings()
	trailing := c.IssuedAt.Add(-100 * time.Millisecond)
	if err := requirePendingAt(continuation, trailing); err != nil {
		t.Fatal("database time 100ms behind application IssuedAt denied", err)
	}
	if _, err := recordAttemptAt(continuation, c.AllowedMethods[0], trailing, c.Version); err != nil {
		t.Fatal("attempt at database time 100ms behind application IssuedAt denied", err)
	}
	if at, err := continuationAt(continuation, trailing); err != nil || !at.Equal(c.IssuedAt) {
		t.Fatal("deadline instant is not the later application stamp", at, err)
	}
	for _, at := range []time.Time{c.IssuedAt.Add(-identity.MaximumStampLead - time.Nanosecond), c.ExpiresAt, {}} {
		if requirePendingAt(continuation, at) == nil {
			t.Fatal("continuation admitted beyond the stamp lead, at expiry or at zero time", at)
		}
		if _, err := recordAttemptAt(continuation, c.AllowedMethods[0], at, c.Version); err == nil {
			t.Fatal("attempt admitted beyond the stamp lead, at expiry or at zero time", at)
		}
	}
}

func TestTrustedDeviceEvaluateTrailsSessionIssuedAt(t *testing.T) {
	state, _ := deviceCompletionFixture(t)
	policy, issued, device := state.engine.config.Policy, state.row.issued, state.input.Device
	if _, err := evaluateTrustedDeviceAt(policy, issued.Add(-100*time.Millisecond), issued, device); err != nil {
		t.Fatal("database time 100ms behind the device's session IssuedAt denied", err)
	}
	for _, at := range []time.Time{issued.Add(-identity.MaximumStampLead - time.Nanosecond), device.ExpiresAt} {
		if _, err := evaluateTrustedDeviceAt(policy, at, issued, device); err == nil {
			t.Fatal("device admitted beyond the stamp lead or at expiry", at)
		}
	}
}

func TestTrustedDeviceIssueSessionTrailsApplicationStamps(t *testing.T) {
	record := passwordMFALocaleFactorSession(t, "totp", "BgYGBgYGBgYGBgYGBgYGBg", 7, 9)
	s, err := record.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	m, err := record.MFAAuthentication().Bindings()
	if err != nil {
		t.Fatal(err)
	}
	latest := s.IssuedAt
	for _, stamp := range []time.Time{s.LastActivityAt, s.Authentication.Proof.IssuedAt, m.VerifiedAt} {
		if stamp.After(latest) {
			latest = stamp
		}
	}
	if !m.ValidUntil.After(latest) {
		t.Fatal("fixture MFA window ends before its stamps")
	}
	if !trustedDeviceIssueSessionLive(record, s, m, latest.Add(-100*time.Millisecond)) {
		t.Fatal("database time 100ms behind the session's application stamps denied")
	}
	for _, at := range []time.Time{latest.Add(-identity.MaximumStampLead - time.Nanosecond), m.ValidUntil} {
		if trustedDeviceIssueSessionLive(record, s, m, at) {
			t.Fatal("session admitted beyond the stamp lead or at MFA expiry", at)
		}
	}
}
