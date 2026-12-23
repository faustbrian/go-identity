package valkey

import (
	"errors"
	"fmt"
	"testing"
)

// The exported errors carry the v1 contract identities and keep sentinel
// matching through wrapping.
func TestErrorsCarryV1Identities(t *testing.T) {
	for want, err := range map[string]error{
		"identity/risk/valkey:outcome-unknown": ErrOutcomeUnknown,
		"identity/risk/valkey:unavailable":     ErrUnavailable,
	} {
		if err.Error() != want {
			t.Fatal("error identity is not the v1 identity", err.Error(), want)
		}
		if !errors.Is(fmt.Errorf("wrapped: %w", err), err) {
			t.Fatal("wrapped error lost sentinel matching", want)
		}
	}
	if errors.Is(ErrOutcomeUnknown, ErrUnavailable) || errors.Is(ErrUnavailable, ErrOutcomeUnknown) {
		t.Fatal("distinct v1 errors matched each other")
	}
}
