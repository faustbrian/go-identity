package postgres

import (
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

// An absent checkpoint is the kernel's retryable pending class and keeps its
// own sentinel; every other result passes unchanged.
func TestOTPCompletionSourcePendingClass(t *testing.T) {
	absent := userAnonymizeCompletionPending(ErrOTPAnonymizationCompletionAbsent)
	if !errors.Is(absent, kernel.ErrUserAnonymizeCompletionPending) || !errors.Is(absent, ErrOTPAnonymizationCompletionAbsent) {
		t.Fatal("an absent checkpoint is not the pending class with its sentinel", absent)
	}
	for name, err := range map[string]error{
		"nil":         nil,
		"unavailable": identity.UnavailableError{},
		"invalid":     identity.InvalidInputError{Field: "x"},
		"conflict":    identity.ConflictError{},
		"unknown":     ErrOTPAnonymizationCompletionOutcomeUnknown,
	} {
		got := userAnonymizeCompletionPending(err)
		if got != err || errors.Is(got, kernel.ErrUserAnonymizeCompletionPending) {
			t.Fatal("a non-absent result changed", name, got)
		}
	}
}
