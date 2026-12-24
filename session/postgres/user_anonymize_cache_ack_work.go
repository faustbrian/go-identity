package postgres

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/jackc/pgx/v5"
)

// ReadUserAnonymizeSessionCacheCompletion authenticates retained cache
// acknowledgement evidence for the exact original scope in the caller's
// transaction. The trusted owner must supply the same primary selected by this
// completion worker, hold the pending admission lock, and own the transaction's
// complete lifetime. This method never begins, commits, rolls back, or retains
// that transaction. The earlier caller deadline or configured finite read
// budget bounds the read.
//
// Only the local projection digest and durable primary evidence are read; no
// cache I/O, progress mutation, new acknowledgement, or authority is produced.
// ErrRecordAbsent does not imply exhausted progress. Malformed input,
// cancellation, deadline, and unavailable evidence retain redacted distinctions.
func (s *AnonymizedSessionCacheCompletion) ReadUserAnonymizeSessionCacheCompletion(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope) (identity.LifecycleAcknowledgementV1, error) {
	var zero identity.LifecycleAcknowledgementV1
	if s == nil || !constructedSessionCacheInvalidator(s.invalidator) || nilSessionHandle(tx) || !validSessionCompletionScope(ctx, scope) {
		return zero, identity.InvalidInputError{Field: "session_anonymization_cache_completion_scope"}
	}
	call, cancel := context.WithTimeout(ctx, s.invalidator.targets.repository.maximumDuration)
	defer cancel()
	if err := checkSessionCacheProjection(call, s.invalidator.cache, s.invalidator.projection); err != nil {
		return zero, err
	}
	ack, err := s.read(call, tx, scope)
	if err != nil {
		return zero, userAnonymizeCompletionPending(err)
	}
	if err := checkSessionCacheProjection(call, s.invalidator.cache, s.invalidator.projection); err != nil {
		return zero, err
	}
	return ack, nil
}
