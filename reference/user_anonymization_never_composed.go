package reference

import (
	"errors"

	kernel "github.com/faustbrian/go-identity/postgres"
)

// UserAnonymizationConsumerNeverComposedError is the terminal answer for an
// owner application whose consumer settlement already closed as never
// composed for this generation. Nothing remains to apply or retry: the
// generation is settled and its never-composed row cannot be replaced. It
// unwraps to kernel.ErrUserAnonymizeConsumerNeverComposed.
type UserAnonymizationConsumerNeverComposedError struct{}

func (UserAnonymizationConsumerNeverComposedError) Error() string {
	return "reference: user anonymization consumer closed as never composed"
}

// Unwrap keeps the kernel sentinel in the chain.
func (UserAnonymizationConsumerNeverComposedError) Unwrap() error {
	return kernel.ErrUserAnonymizeConsumerNeverComposed
}

// Terminal reports that the consumer is closed for good; callers stop
// dispatching it rather than retrying.
func (UserAnonymizationConsumerNeverComposedError) Terminal() bool { return true }

// userAnonymizationOwnerApplication maps the kernel's never-composed sentinel
// from an owner application's Apply or Status to the terminal Reference error,
// passing every other result unchanged.
func userAnonymizationOwnerApplication[T any](result T, err error) (T, error) {
	if errors.Is(err, kernel.ErrUserAnonymizeConsumerNeverComposed) {
		var zero T
		return zero, UserAnonymizationConsumerNeverComposedError{}
	}
	return result, err
}
