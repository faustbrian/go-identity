package postgres

import (
	"context"
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
)

func TestAnonymizedExportBatchRejectsUnconfiguredStore(t *testing.T) {
	scope := UserAnonymizeExportScope{
		TenantID: "AQEBAQEBAQEBAQEBAQEBAQ", UserID: "AwMDAwMDAwMDAwMDAwMDAw",
		CascadeID: "AgICAgICAgICAgICAgICAg", Generation: 1,
	}
	for _, store := range []*PrivacyExportWorkerStore{nil, {}} {
		got, err := store.ScheduleAnonymizedExportBatch(context.Background(), scope, 0, 1)
		if !errors.As(err, new(identity.InvalidInputError)) || len(got.Jobs) != 0 || got.More {
			t.Fatal("an unconfigured store returned a batch or the wrong error", err)
		}
	}
}

func TestAnonymizedExportHoldMatchesNativeTransitions(t *testing.T) {
	for _, tc := range []struct {
		name              string
		original, current bool
		hold, privacy     uint64
		want              bool
	}{
		{"unchanged", false, false, 0, 0, true},
		{"placed", false, true, 1, 1, true},
		{"released", true, false, 1, 0, true},
		{"placed then released", false, false, 2, 1, true},
		{"released then placed", true, true, 2, 1, true},
		{"phantom privacy advance", false, true, 1, 2, false},
		{"phantom hold state", false, true, 2, 1, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := anonymizedExportHoldMatches(tc.original, tc.current, tc.hold, tc.privacy); got != tc.want {
				t.Fatalf("hold and privacy delta accepted=%v, want %v", got, tc.want)
			}
		})
	}
}
