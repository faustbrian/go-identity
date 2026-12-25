package mfapostgres

import (
	"context"

	identity "github.com/faustbrian/go-identity"
)

// uncommittedCause reports the caller's cancellation or passed deadline for
// an operation that did not commit. A committed result is final: a deadline
// that passes after the commit never replaces or clears it.
func uncommittedCause(ctx context.Context, outcome identity.CommitOutcome) error {
	if outcome == identity.CommitOutcomeCommitted {
		return nil
	}
	return identity.CallerCause(ctx)
}
