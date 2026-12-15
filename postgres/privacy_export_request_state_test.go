package postgres

import (
	"errors"
	"math"
	"testing"

	identity "github.com/faustbrian/go-identity"
)

func TestPrivacyExportRequestStateRequiresCurrentExactActiveOwner(t *testing.T) {
	owner := privacyExportRequestStateRow{tenant: "tenant-a", user: "user-a", status: "active", identity: "4", authority: "5", epoch: "6", disposition: "idle"}
	got, err := decodePrivacyExportRequestState(owner, "tenant-a", "user-a")
	if err != nil || got.IdentityVersion != 4 || got.AuthorityVersion != 5 || got.PrivacyEpoch != 6 {
		t.Fatal("current native state unavailable", err)
	}
	for name, mutate := range map[string]func(*privacyExportRequestStateRow){
		"other tenant":           func(r *privacyExportRequestStateRow) { r.tenant = "tenant-b" },
		"other subject":          func(r *privacyExportRequestStateRow) { r.user = "user-b" },
		"zero identity version":  func(r *privacyExportRequestStateRow) { r.identity = "0" },
		"noncanonical authority": func(r *privacyExportRequestStateRow) { r.authority = "05" },
		"epoch exhaustion":       func(r *privacyExportRequestStateRow) { r.epoch = "18446744073709551615" },
		"invalid privacy epoch":  func(r *privacyExportRequestStateRow) { r.epoch = "6.5" },
		"suspended":              func(r *privacyExportRequestStateRow) { r.status = "suspended" },
		"erasure pending":        func(r *privacyExportRequestStateRow) { r.disposition = "anonymization-pending" },
	} {
		t.Run(name, func(t *testing.T) {
			changed := owner
			mutate(&changed)
			if result, err := decodePrivacyExportRequestState(changed, "tenant-a", "user-a"); err == nil || result != (PrivacyExportRequestState{}) {
				t.Fatal("unusable intake state escaped", err)
			}
		})
	}
	owner.identity, owner.authority = "18446744073709551615", "18446744073709551615"
	if got, err := decodePrivacyExportRequestState(owner, "tenant-a", "user-a"); err != nil || got.IdentityVersion != math.MaxUint64 || got.AuthorityVersion != math.MaxUint64 {
		t.Fatal("valid native version range narrowed", err)
	}
	var repository *Repository
	if _, err := repository.PrivacyExportRequestState(t.Context(), "tenant-a", "user-a"); err == nil {
		t.Fatal("unconfigured native reader admitted")
	}
	owner.status = "suspended"
	var denied identity.ForbiddenError
	if _, err := decodePrivacyExportRequestState(owner, "tenant-a", "user-a"); !errors.As(err, &denied) {
		t.Fatal("inactive owner did not deny", err)
	}
}
