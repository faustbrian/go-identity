package postgres

import (
	"errors"
	"fmt"
	"testing"

	identity "github.com/faustbrian/go-identity"
)

func TestUserAnonymizeCompletionPendingIsDistinctAndWrappable(t *testing.T) {
	native := errors.New("native: checkpoint absent")
	wrapped := fmt.Errorf("%w: %w", ErrUserAnonymizeCompletionPending, native)
	if !errors.Is(wrapped, ErrUserAnonymizeCompletionPending) || !errors.Is(wrapped, native) {
		t.Fatal("a source must keep both the kernel class and its own sentinel")
	}
	for _, other := range []error{identity.UnavailableError{}, identity.InvalidInputError{Field: "x"}, identity.ConflictError{}, identity.ForbiddenError{}} {
		if errors.Is(other, ErrUserAnonymizeCompletionPending) {
			t.Fatal("a typed failure must not read as a retryable pending completion", other)
		}
	}
}
