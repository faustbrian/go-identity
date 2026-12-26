package reference

import (
	"errors"
	"fmt"
	"testing"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

func TestUserAnonymizationOwnerApplicationMapsNeverComposedToTerminal(t *testing.T) {
	wrapped := fmt.Errorf("owner: %w", kernel.ErrUserAnonymizeConsumerNeverComposed)
	got, err := userAnonymizationOwnerApplication(kernel.AppliedUserAnonymizeSession{EvidenceKeyVersion: 9}, wrapped)
	var terminal UserAnonymizationConsumerNeverComposedError
	if !errors.As(err, &terminal) || !terminal.Terminal() || !errors.Is(err, kernel.ErrUserAnonymizeConsumerNeverComposed) || got != (kernel.AppliedUserAnonymizeSession{}) {
		t.Fatal("a never-composed consumer did not map to the terminal Reference answer", err)
	}
	for _, other := range []error{nil, kernel.ErrUserAnonymizeCompletionPending, identity.UnavailableError{}, identity.ConflictError{}} {
		applied := kernel.AppliedUserAnonymizeSession{EvidenceKeyVersion: 9}
		got, err := userAnonymizationOwnerApplication(applied, other)
		if err != other || got != applied || errors.As(err, &terminal) {
			t.Fatal("a non-never-composed outcome changed", other)
		}
	}
}
