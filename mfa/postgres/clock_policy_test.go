package mfapostgres

import (
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/risk"
)

// The trusted-device revoke admission reads the application clock while the
// prepared input's CreatedAt is database time. The database leading the
// application clock by 2s or trailing it by 100ms passes the time check (and
// reaches the risk check, which the zero admission refuses); a CreatedAt beyond
// identity.MaximumStampLead ahead is refused before the risk check.
func TestTrustedDeviceRevokeAdmissionJudgesDatabaseCreatedAtAcrossClocks(t *testing.T) {
	check := func(lead time.Duration) error {
		now := time.Now().UTC()
		a := &trustedDeviceRevokeAdmission{phase: &trustedDeviceRevokePhase{input: &trustedDeviceRevokeInput{CreatedAt: now.Add(lead), Until: now.Add(time.Minute)}}}
		return a.Check(t.Context())
	}
	for _, lead := range []time.Duration{2 * time.Second, -100 * time.Millisecond} {
		if err := check(lead); !errors.Is(err, risk.ErrInvalidProtectedProviderAdmission) {
			t.Fatal("database CreatedAt across clocks refused by the time check", lead, err)
		}
	}
	if err := check(identity.MaximumStampLead + time.Second); !errors.As(err, new(identity.ForbiddenError)) {
		t.Fatal("database CreatedAt beyond the stamp lead admitted", err)
	}
}

// A database CreatedAt follows the application-stamped primary proof only
// within identity.MaximumStampLead in either order.
func TestStampsOrderedAdmitsTheBoundedLead(t *testing.T) {
	proof := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	for _, created := range []time.Time{proof.Add(2 * time.Second), proof.Add(-100 * time.Millisecond), proof.Add(-identity.MaximumStampLead)} {
		if !stampsOrdered(created, proof) {
			t.Fatal("CreatedAt within the stamp lead refused", created)
		}
	}
	if stampsOrdered(proof.Add(-identity.MaximumStampLead-time.Nanosecond), proof) {
		t.Fatal("proof beyond the stamp lead ahead of CreatedAt admitted")
	}
}

// Prepare-time checks judge the application-stamped primary proof at database
// time: database time 100ms behind it or 2s ahead of it reaches the deadline
// at the later instant, and a proof beyond the lead is refused.
func TestSessionStampAtJudgesPrimaryProofAcrossClocks(t *testing.T) {
	proof := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	until := proof.Add(time.Minute)
	for _, database := range []time.Time{proof.Add(-100 * time.Millisecond), proof.Add(2 * time.Second)} {
		at, err := sessionStampAt(database, proof)
		if err != nil || !at.Before(until) || at.Before(database) || at.Before(proof) {
			t.Fatal("primary proof across clocks refused", database, at, err)
		}
	}
	if _, err := sessionStampAt(proof.Add(-identity.MaximumStampLead-time.Nanosecond), proof); err == nil {
		t.Fatal("primary proof beyond the stamp lead admitted")
	}
}
