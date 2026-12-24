package postgres

import (
	"errors"
	"fmt"

	kernel "github.com/faustbrian/go-identity/postgres"
)

// userAnonymizeCompletionPending marks an absent email checkpoint as the
// kernel's retryable kernel.ErrUserAnonymizeCompletionPending class for the
// completion source, keeping ErrLifecycleCheckpointAbsent in the chain. Other
// errors pass unchanged.
func userAnonymizeCompletionPending(err error) error {
	if errors.Is(err, ErrLifecycleCheckpointAbsent) {
		return fmt.Errorf("%w: %w", kernel.ErrUserAnonymizeCompletionPending, err)
	}
	return err
}
