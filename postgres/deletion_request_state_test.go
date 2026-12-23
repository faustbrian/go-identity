package postgres

import (
	"errors"
	"math"
	"testing"

	identity "github.com/faustbrian/go-identity"
)

func TestDeletionRequestStateRequiresTheExactActiveOwner(t *testing.T) {
	owner := deletionRequestStateRow{tenant: "tenant-a", user: "user-a", status: "active", disposition: "idle", version: "4", authority: "5", epoch: "6", hold: "7"}
	got, err := decodeDeletionRequestState(owner, "tenant-a", "user-a")
	if err != nil || got != (DeletionRequestState{UserVersion: 4, AuthorityVersion: 5, PrivacyEpoch: 6, LegalHoldVersion: 7}) {
		t.Fatal("current native state unavailable", err)
	}
	for name, c := range map[string]struct {
		mutate    func(*deletionRequestStateRow)
		forbidden bool
	}{
		"other tenant":          {func(r *deletionRequestStateRow) { r.tenant = "tenant-b" }, false},
		"other subject":         {func(r *deletionRequestStateRow) { r.user = "user-b" }, false},
		"zero version":          {func(r *deletionRequestStateRow) { r.version = "0" }, false},
		"noncanonical hold":     {func(r *deletionRequestStateRow) { r.hold = "07" }, false},
		"fractional epoch":      {func(r *deletionRequestStateRow) { r.epoch = "6.5" }, false},
		"overflowing authority": {func(r *deletionRequestStateRow) { r.authority = "18446744073709551616" }, false},
		"suspended":             {func(r *deletionRequestStateRow) { r.status = "suspended" }, true},
		"exhausted version":     {func(r *deletionRequestStateRow) { r.version = "18446744073709551615" }, true},
		"exhausted authority":   {func(r *deletionRequestStateRow) { r.authority = "18446744073709551615" }, true},
		"exhausted epoch":       {func(r *deletionRequestStateRow) { r.epoch = "18446744073709551615" }, true},
		"deletion pending":      {func(r *deletionRequestStateRow) { r.disposition = "deletion-pending" }, true},
	} {
		t.Run(name, func(t *testing.T) {
			changed := owner
			c.mutate(&changed)
			result, err := decodeDeletionRequestState(changed, "tenant-a", "user-a")
			if err == nil || result != (DeletionRequestState{}) || errors.As(err, new(identity.ForbiddenError)) != c.forbidden {
				t.Fatal("unusable request state escaped", err)
			}
		})
	}
	owner.hold = "18446744073709551615"
	if got, err := decodeDeletionRequestState(owner, "tenant-a", "user-a"); err != nil || got.LegalHoldVersion != math.MaxUint64 {
		t.Fatal("valid legal-hold version range narrowed", err)
	}
	if !errors.As(absentDenied(identity.ErrUserAbsent), new(identity.ForbiddenError)) || !errors.As(absentDenied(identity.UnavailableError{}), new(identity.UnavailableError)) {
		t.Fatal("absent subject not a definite refusal, or an outage hidden")
	}
	var repository *Repository
	if _, err := repository.DeletionRequestState(t.Context(), "tenant-a", "user-a"); err == nil {
		t.Fatal("unconfigured native reader admitted")
	}
}
