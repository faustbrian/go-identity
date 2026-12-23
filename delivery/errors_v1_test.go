package delivery

import (
	"errors"
	"fmt"
	"testing"
)

// The exported errors carry the v1 contract identities and keep sentinel
// matching through wrapping; the typed unknown outcome keeps its identity.
func TestErrorsCarryV1Identities(t *testing.T) {
	sentinels := map[string]error{
		"identity/delivery:conflict":        ErrConflict,
		"identity/delivery:forbidden":       ErrForbidden,
		"identity/delivery:invalid-input":   ErrInvalidInput,
		"identity/delivery:not-found":       ErrNotFound,
		"identity/delivery:outcome-unknown": ErrOutcomeUnknown,
		"identity/delivery:unavailable":     ErrUnavailable,
	}
	for want, err := range sentinels {
		if err.Error() != want {
			t.Fatal("error identity is not the v1 identity", err.Error(), want)
		}
		if !errors.Is(fmt.Errorf("wrapped: %w", err), err) {
			t.Fatal("wrapped error lost sentinel matching", want)
		}
		for other, distinct := range sentinels {
			if other != want && errors.Is(err, distinct) {
				t.Fatal("distinct v1 errors matched each other", want, other)
			}
		}
	}
	typed := OutcomeUnknownError{IntentID: "intent"}
	if typed.Error() != "identity/delivery:outcome-unknown" || !errors.Is(typed, ErrOutcomeUnknown) {
		t.Fatal("typed unknown outcome lost its identity", typed.Error())
	}
}
