package postgres

import (
	"errors"
	"fmt"
	"testing"

	"github.com/faustbrian/go-identity/delivery"
)

// The worker errors carry the v1 identities and still match the delivery
// sentinels callers check today.
func TestWorkerErrorsCarryV1Identities(t *testing.T) {
	for want, err := range map[string]error{
		"identity/delivery/postgres:commit-unknown": ErrCommitUnknown,
		"identity/delivery/postgres:lease-lost":     ErrLeaseLost,
	} {
		if err.Error() != want || !errors.Is(fmt.Errorf("wrapped: %w", err), err) {
			t.Fatal("worker error lost its v1 identity", err, want)
		}
	}
	if errors.Is(ErrCommitUnknown, ErrLeaseLost) || errors.Is(ErrLeaseLost, ErrCommitUnknown) {
		t.Fatal("distinct worker errors matched each other")
	}
	commit := error(commitUnknownError{})
	if !errors.Is(commit, ErrCommitUnknown) || !errors.Is(commit, delivery.ErrOutcomeUnknown) || errors.Is(commit, delivery.ErrConflict) || commit.Error() != ErrCommitUnknown.Error() {
		t.Fatal("commit-unknown lost its classification", commit)
	}
	lease := error(leaseLostError{})
	if !errors.Is(lease, ErrLeaseLost) || !errors.Is(lease, delivery.ErrConflict) || errors.Is(lease, delivery.ErrOutcomeUnknown) || lease.Error() != ErrLeaseLost.Error() {
		t.Fatal("lease-lost lost its classification", lease)
	}
}
