package mfapostgres

import (
	"context"
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
)

// The straddle expires inside year 9999 in its own zone and in year 10000
// in UTC, where these enrollments hold and persist it.
var (
	yearWest     = time.FixedZone("west", -5*3600)
	yearInside   = time.Date(9999, 12, 31, 18, 50, 0, 0, yearWest)
	yearStraddle = time.Date(9999, 12, 31, 18, 58, 0, 0, yearWest)
)

func requireFactorAuthorityRefusal(t *testing.T, err error) {
	t.Helper()
	var invalid identity.InvalidInputError
	if !errors.As(err, &invalid) || invalid.Field != "factor_authority" {
		t.Fatalf("admitted a lifetime ending in UTC year 10000: %v", err)
	}
}

func TestEnrollmentsRefuseLifetimesOutsideUTCYears(t *testing.T) {
	if end := yearStraddle.Add(5 * time.Minute); end.Year() != 9999 || end.UTC().Year() != 10000 {
		t.Fatal("fixture does not straddle the UTC year")
	}
	t.Run("otp", func(t *testing.T) {
		m := pendingOTPFixture()
		m.CreatedAt, m.ExpiresAt = yearInside, yearInside.Add(5*time.Minute)
		if _, err := NewPreparedOTPEnrollment(m); err != nil {
			t.Fatalf("refused a lifetime inside UTC year 9999: %v", err)
		}
		m.CreatedAt, m.ExpiresAt = yearStraddle, yearStraddle.Add(5*time.Minute)
		_, err := NewPreparedOTPEnrollment(m)
		requireFactorAuthorityRefusal(t, err)
	})
	t.Run("totp", func(t *testing.T) {
		keys, _ := keyring.New(map[string][]byte{"wrap-v1": make([]byte, 32)})
		preparer, err := NewTOTPEnrollmentPreparer(keys, "wrap-v1")
		if err != nil {
			t.Fatal("fixture composition unavailable")
		}
		r := TOTPEnrollmentPreparation{TenantID: "tenant-a", UserID: "user-a", FactorID: "AAAAAAAAAAAAAAAAAAAAAQ", AuthorityVersion: 1, CreatedAt: yearInside, TTL: 5 * time.Minute, Profile: mfa.TOTPProfile{Algorithm: "SHA1", Digits: 6, Period: 30 * time.Second, Issuer: "Example"}}
		if _, err := preparer.Prepare(context.Background(), r); err != nil {
			t.Fatalf("refused a lifetime inside UTC year 9999: %v", err)
		}
		r.CreatedAt = yearStraddle
		_, err = preparer.Prepare(context.Background(), r)
		requireFactorAuthorityRefusal(t, err)
	})
	t.Run("security key", func(t *testing.T) {
		r := securityKeyEnrollmentPreparation()
		r.CreatedAt, r.TTL = yearInside, 5*time.Minute
		if _, err := NewPreparedSecurityKeyEnrollment(securityKeyEnrollmentInput(t, false, false), r); err != nil {
			t.Fatalf("refused a lifetime inside UTC year 9999: %v", err)
		}
		r.CreatedAt = yearStraddle
		_, err := NewPreparedSecurityKeyEnrollment(securityKeyEnrollmentInput(t, false, false), r)
		requireFactorAuthorityRefusal(t, err)
	})
	t.Run("trusted device", func(t *testing.T) {
		if !trustedDeviceIssueTime(yearInside.Add(5*time.Minute)) || trustedDeviceIssueTime(yearStraddle.Add(5*time.Minute)) {
			t.Fatal("trusted device issue time is not bounded in UTC")
		}
	})
}
