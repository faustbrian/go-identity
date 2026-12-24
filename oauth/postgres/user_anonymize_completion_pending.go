package postgres

import (
	"errors"
	"fmt"

	kernel "github.com/faustbrian/go-identity/postgres"
)

// userAnonymizeCompletionPending marks an absent OAuth acknowledgement as the
// kernel's retryable kernel.ErrUserAnonymizeCompletionPending class for the
// completion source, keeping ErrUserAnonymizationAcknowledgementAbsent in the
// chain. Other errors pass unchanged.
func userAnonymizeCompletionPending(err error) error {
	if errors.Is(err, ErrUserAnonymizationAcknowledgementAbsent) {
		return fmt.Errorf("%w: %w", kernel.ErrUserAnonymizeCompletionPending, err)
	}
	return err
}
