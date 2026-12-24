package postgres

import (
	"context"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/jackc/pgx/v5"
)

// ReadUserAnonymizeSessionCompletion authenticates the retained session
// checkpoint for the exact original scope inside the caller's transaction.
// The trusted owner must supply the same primary selected by this store, hold
// the pending admission lock, and own the transaction's complete lifetime.
// This method never begins, commits, rolls back, or retains that transaction.
// The earlier caller deadline or configured finite read budget bounds the read.
// ErrRecordAbsent does not imply drained data; malformed input, cancellation,
// deadline, and unavailable evidence retain their redacted typed distinctions.
// Historical evidence grants no credential, cache, or business authority.
func (s *AnonymizedSessionCompletion) ReadUserAnonymizeSessionCompletion(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope) (identity.LifecycleAcknowledgementV1, error) {
	if s == nil || s.repository == nil || nilSessionHandle(tx) || !validSessionCompletionScope(ctx, scope) ||
		s.repository.maximumDuration <= 0 || s.repository.maximumDuration > time.Minute {
		return identity.LifecycleAcknowledgementV1{}, identity.InvalidInputError{Field: "session_anonymization_completion_scope"}
	}
	call, cancel := context.WithTimeout(ctx, s.repository.maximumDuration)
	defer cancel()
	if err := call.Err(); err != nil {
		return identity.LifecycleAcknowledgementV1{}, readError(call, err)
	}
	ack, err := s.read(call, tx, scope)
	return ack, userAnonymizeCompletionPending(err)
}
