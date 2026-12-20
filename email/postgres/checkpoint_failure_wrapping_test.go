package postgres

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
)

func TestCheckpointFailurePreservesWrappedTypedClassification(t *testing.T) {
	for _, cause := range []error{identity.InvalidInputError{Field: "checkpoint"}, identity.ConflictError{}, identity.UnavailableError{}, identity.CancelledError{}, identity.DeadlineExceededError{}} {
		wrapped := fmt.Errorf("owned checkpoint: %w", cause)
		got := checkpointFailure(t.Context(), wrapped)
		if !errors.Is(got, cause) {
			t.Fatal("checkpoint failure erased original wrapped error classification")
		}
		if strings.Contains(got.Error(), "owned checkpoint") {
			t.Fatal("checkpoint classification exposed wrapper diagnostics")
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if got := checkpointFailure(ctx, identity.ConflictError{}); !errors.Is(got, context.Canceled) {
		t.Fatal("canceled caller lost priority over typed storage outcome")
	}
	if _, ok := errors.AsType[identity.UnavailableError](checkpointFailure(t.Context(), errors.New("private storage diagnostic"))); !ok {
		t.Fatal("unknown storage failure lost redacted unavailable classification")
	}
}
