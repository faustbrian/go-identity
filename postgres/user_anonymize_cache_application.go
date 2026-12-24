package postgres

import (
	"context"
	"time"

	identity "github.com/faustbrian/go-identity"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
)

const userAnonymizeAppliedSessionCacheConsumer = "identity/session/valkey"

// UserAnonymizeSessionCacheCompletionSource is the trusted same-primary Valkey
// acknowledgement store. It must authenticate the selected projection and the
// signed revision against actual exhausted progress in the borrowed transaction.
// It must not finish that transaction or make cache calls.
// It wraps ErrUserAnonymizeCompletionPending while nothing is recorded yet.
type UserAnonymizeSessionCacheCompletionSource interface {
	ReadUserAnonymizeSessionCacheCompletion(context.Context, pgx.Tx, UserAnonymizeCascadeScope) (identity.LifecycleAcknowledgementV1, error)
}

// UserAnonymizeSessionCacheApplicationConfig pins only the distinct frozen
// Valkey consumer and original retention contract.
type UserAnonymizeSessionCacheApplicationConfig struct {
	ConsumerContract       StatusConsumerContract
	RetentionPolicyVersion uint64
	MaximumDuration        time.Duration
	Completion             UserAnonymizeSessionCacheCompletionSource
}

// UserAnonymizeSessionCacheApplication records one Valkey consumer application
// on behalf of the owner; it never completes the account.
type UserAnonymizeSessionCacheApplication struct {
	application *UserAnonymizeSessionApplication
}

// NewUserAnonymizeSessionCacheApplication selects the trusted native source
// without I/O. Apply the Valkey owner application migration before use.
func NewUserAnonymizeSessionCacheApplication(pool *database.Pool, config UserAnonymizeSessionCacheApplicationConfig) (*UserAnonymizeSessionCacheApplication, error) {
	if nilQueryDependency(config.Completion) {
		return nil, identity.InvalidInputError{Field: "user_anonymize_session_cache_application"}
	}
	application, err := newUserAnonymizeSessionApplication(pool, UserAnonymizeConsumerSelection{
		ID: userAnonymizeAppliedSessionCacheConsumer, Contract: config.ConsumerContract, RetentionPolicyVersion: config.RetentionPolicyVersion,
	}, config.MaximumDuration, config.Completion.ReadUserAnonymizeSessionCacheCompletion)
	if err != nil {
		return nil, err
	}
	return &UserAnonymizeSessionCacheApplication{application: application}, nil
}

// Apply records the verified exhausted Valkey acknowledgement for the exact
// scope from trusted dispatch. It never mutates the cache, either consumer's
// acknowledgement, or the user's pending state. Retry or read Status if the
// original commit outcome is unknown.
func (s *UserAnonymizeSessionCacheApplication) Apply(ctx context.Context, scope UserAnonymizeCascadeScope) (AppliedUserAnonymizeSession, error) {
	if s == nil {
		return AppliedUserAnonymizeSession{}, identity.InvalidInputError{Field: "user_anonymize_session_cache_application"}
	}
	return s.application.apply(ctx, scope, userAnonymizeAppliedSessionCacheConsumer)
}

// Status returns only the retained cache consumer application for the trusted
// original scope. It neither confirms new authority nor re-runs cache work.
func (s *UserAnonymizeSessionCacheApplication) Status(ctx context.Context, scope UserAnonymizeCascadeScope) (AppliedUserAnonymizeSession, error) {
	if s == nil {
		return AppliedUserAnonymizeSession{}, identity.InvalidInputError{Field: "user_anonymize_session_cache_application"}
	}
	return s.application.status(ctx, scope, userAnonymizeAppliedSessionCacheConsumer)
}

const insertUserAnonymizeSessionCacheApplicationSQL = insertAnonymizeSessionApplicationPrefix + userAnonymizeAppliedSessionCacheConsumer + insertAnonymizeSessionApplicationSuffix
const readUserAnonymizeSessionCacheApplicationSQL = readAnonymizeSessionApplicationPrefix + userAnonymizeAppliedSessionCacheConsumer + readAnonymizeSessionApplicationSuffix

func validSessionCacheApplicationAcknowledgement(ack identity.LifecycleAcknowledgementV1, scope UserAnonymizeCascadeScope, admission UserAnonymizeConsumerAdmission, contractVersion uint32) bool {
	if !validUserAnonymizeApplicationAcknowledgement(ack, scope, admission, contractVersion, userAnonymizeAppliedSessionCacheConsumer) {
		return false
	}
	// The native completion reader verifies this against its actual exhausted
	// progress and projection. The owner additionally rejects any other shape.
	r := ack.Record()
	return r.CheckpointVersion > 0 && r.CheckpointVersion == r.MutationVersion
}
