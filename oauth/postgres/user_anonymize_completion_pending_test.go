package postgres

import (
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

func TestUserAnonymizeCompletionSourceWrapsPending(t *testing.T) {
	absent := userAnonymizeCompletionPending(ErrUserAnonymizationAcknowledgementAbsent)
	if !errors.Is(absent, kernel.ErrUserAnonymizeCompletionPending) || !errors.Is(absent, ErrUserAnonymizationAcknowledgementAbsent) {
		t.Fatal("an absent OAuth acknowledgement must read as retryable pending and keep its own sentinel")
	}
	for _, other := range []error{nil, identity.UnavailableError{}, identity.InvalidInputError{Field: "x"}, identity.ConflictError{}} {
		if got := userAnonymizeCompletionPending(other); got != other || got != nil && errors.Is(got, kernel.ErrUserAnonymizeCompletionPending) {
			t.Fatal("a non-absent outcome must pass unchanged", other)
		}
	}
}
