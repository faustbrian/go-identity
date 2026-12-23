package postgres

import (
	"errors"

	"github.com/faustbrian/go-identity/delivery"
)

var (
	// ErrCommitUnknown reports a worker claim, renewal or completion whose
	// commit acknowledgement was lost: recover the same intent and command on
	// the primary. Every such error also matches delivery.ErrOutcomeUnknown.
	ErrCommitUnknown = errors.New("identity/delivery/postgres:commit-unknown")
	// ErrLeaseLost reports a worker whose generation a later generation has
	// replaced: a stale generation cannot overwrite a later worker. A lapsed
	// lease, cancellation or effect expiry is an ordinary delivery.ErrConflict.
	// Every such error also matches delivery.ErrConflict.
	ErrLeaseLost = errors.New("identity/delivery/postgres:lease-lost")
)

// commitUnknownError matches ErrCommitUnknown and delivery.ErrOutcomeUnknown,
// so delivery callers are unchanged.
type commitUnknownError struct{}

func (commitUnknownError) Error() string { return ErrCommitUnknown.Error() }

func (commitUnknownError) Is(target error) bool {
	return target == ErrCommitUnknown || target == delivery.ErrOutcomeUnknown
}

// leaseLostError matches ErrLeaseLost and delivery.ErrConflict, so delivery
// callers are unchanged.
type leaseLostError struct{}

func (leaseLostError) Error() string { return ErrLeaseLost.Error() }

func (leaseLostError) Is(target error) bool {
	return target == ErrLeaseLost || target == delivery.ErrConflict
}
