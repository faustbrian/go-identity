package postgres

import (
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
)

func TestLogoutRowRefusesTimesOutsideUTCYears(t *testing.T) {
	command, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	west := time.FixedZone("west", -5*3600)
	row := func(issued time.Time) logoutRow {
		return logoutRow{TenantID: "tenant-a", StartCommandID: command, StateKeyVersion: 1, StateDigest: [32]byte{1},
			CallbackOrigin: "https://tenant.example", IssuedAt: issued, ExpiresAt: issued.Add(5 * time.Minute)}
	}
	if _, err := row(time.Date(9999, 12, 31, 18, 50, 0, 0, west)).aad(); err != nil {
		t.Fatalf("refused a row inside UTC year 9999: %v", err)
	}
	straddle := row(time.Date(9999, 12, 31, 18, 58, 0, 0, west))
	if straddle.ExpiresAt.Year() != 9999 || straddle.ExpiresAt.UTC().Year() != 10000 {
		t.Fatal("fixture does not straddle the UTC year")
	}
	_, err = straddle.aad()
	var forbidden identity.ForbiddenError
	if !errors.As(err, &forbidden) {
		t.Fatalf("row that encodes as UTC year 10000 answered %T %v, want ForbiddenError", err, err)
	}
}
