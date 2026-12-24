package postgres

import (
	"context"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/i18n"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/jackc/pgx/v5"
)

// ReadUserAnonymizePreferenceCompletion authenticates the retained preference
// checkpoint for the exact original scope inside the caller's transaction.
// The trusted identity owner must use the same primary as this contributor,
// hold the original pending admission lock, and own the transaction's complete
// lifetime. This method never begins, commits, rolls back, or retains it.
// The earlier caller deadline or configured MaximumDuration bounds the read.
// ErrPreferenceAnonymizationCheckpointAbsent proves neither absent nor drained
// data; malformed input, cancellation, deadline, and unavailable evidence retain
// their native redacted distinctions. Historical evidence grants no current
// preference, cache, or account-closure authority.
func (s *UserAnonymizePreferenceContributor) ReadUserAnonymizePreferenceCompletion(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope) (identity.LifecycleAcknowledgementV1, error) {
	if s == nil || s.pool == nil || nilPreferenceDependency(tx) || !validPreferenceAnonymizationScope(ctx, scope) ||
		s.maximumDuration < time.Millisecond || s.maximumDuration > 5*time.Second {
		return identity.LifecycleAcknowledgementV1{}, i18n.PreferenceInputError{}
	}
	call, cancel := context.WithTimeout(ctx, s.maximumDuration)
	defer cancel()
	if err := call.Err(); err != nil {
		return identity.LifecycleAcknowledgementV1{}, err
	}
	ack, err := s.read(call, tx, scope)
	return ack, userAnonymizeCompletionPending(err)
}
