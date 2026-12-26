package postgres

import (
	"context"
	"errors"
	"time"

	identity "github.com/faustbrian/go-identity"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
)

// ErrUserAnonymizeAuthorizationApplicationAbsent means there is no recorded
// owner application for the exact scope. It is not proof of erasure.
var ErrUserAnonymizeAuthorizationApplicationAbsent = errors.New("identity/postgres: authorization anonymization application absent")

// ErrUserAnonymizeAuthorizationApplicationOutcomeUnknown means the primary did
// not confirm the commit. Read Status or retry the exact original scope.
var ErrUserAnonymizeAuthorizationApplicationOutcomeUnknown = errors.New("identity/postgres: authorization anonymization application outcome unknown")

// UserAnonymizeAuthorizationCompletionSource is the trusted same-primary
// authorization owner (UserAnonymizeAuthorization). It authenticates its
// original acknowledgement inside the supplied transaction and never finishes
// it. It wraps ErrUserAnonymizeCompletionPending while nothing is recorded.
type UserAnonymizeAuthorizationCompletionSource interface {
	ReadUserAnonymizeAuthorizationCompletion(context.Context, pgx.Tx, UserAnonymizeCascadeScope) (identity.LifecycleAcknowledgementV1, error)
}

// UserAnonymizeAuthorizationCacheCompletionSource is the same owner's source
// for the authorization/valkey consumer.
type UserAnonymizeAuthorizationCacheCompletionSource interface {
	ReadUserAnonymizeAuthorizationCacheCompletion(context.Context, pgx.Tx, UserAnonymizeCascadeScope) (identity.LifecycleAcknowledgementV1, error)
}

// UserAnonymizeAuthorizationApplicationConfig pins the authorization contract
// and retention revision to the selected owner.
type UserAnonymizeAuthorizationApplicationConfig struct {
	ConsumerContract       StatusConsumerContract
	RetentionPolicyVersion uint64
	MaximumDuration        time.Duration
	Completion             UserAnonymizeAuthorizationCompletionSource
}

// UserAnonymizeAuthorizationCacheApplicationConfig pins the
// authorization/valkey contract and retention revision.
type UserAnonymizeAuthorizationCacheApplicationConfig struct {
	ConsumerContract       StatusConsumerContract
	RetentionPolicyVersion uint64
	MaximumDuration        time.Duration
	Completion             UserAnonymizeAuthorizationCacheCompletionSource
}

// AppliedUserAnonymizeAuthorization is the owner's record of one original
// authorization acknowledgement, not a new acknowledgement or terminal receipt.
type AppliedUserAnonymizeAuthorization struct {
	AcknowledgementDigest [32]byte
	EvidenceKeyVersion    uint32
	AppliedAt             time.Time
}

// UserAnonymizeAuthorizationApplication records closure of one authorization
// consumer: authorization accepts only Applied (its erasure), and
// authorization/valkey only the cited NotApplicable.
type UserAnonymizeAuthorizationApplication struct {
	application *UserAnonymizeSessionApplication
	consumer    string
}

// NewUserAnonymizeAuthorizationApplication selects the authorization consumer
// without I/O. Install the owner application migrations before use.
func NewUserAnonymizeAuthorizationApplication(pool *database.Pool, config UserAnonymizeAuthorizationApplicationConfig) (*UserAnonymizeAuthorizationApplication, error) {
	if nilQueryDependency(config.Completion) {
		return nil, identity.InvalidInputError{Field: "user_anonymize_authorization_application"}
	}
	application, err := newUserAnonymizeSessionApplication(pool, UserAnonymizeConsumerSelection{
		ID: userAnonymizeAuthorizationConsumer, Contract: config.ConsumerContract, RetentionPolicyVersion: config.RetentionPolicyVersion,
	}, config.MaximumDuration, config.Completion.ReadUserAnonymizeAuthorizationCompletion)
	if err != nil {
		return nil, identity.InvalidInputError{Field: "user_anonymize_authorization_application"}
	}
	return &UserAnonymizeAuthorizationApplication{application: application, consumer: userAnonymizeAuthorizationConsumer}, nil
}

// NewUserAnonymizeAuthorizationCacheApplication selects the
// authorization/valkey consumer. Its not-applicable rule: the authorization
// cache keeps policy manifests keyed by policy revision and no subject-keyed
// entry, and subject authority is read from the primary, which denies once
// the user's epochs are erased.
func NewUserAnonymizeAuthorizationCacheApplication(pool *database.Pool, config UserAnonymizeAuthorizationCacheApplicationConfig) (*UserAnonymizeAuthorizationApplication, error) {
	if nilQueryDependency(config.Completion) {
		return nil, identity.InvalidInputError{Field: "user_anonymize_authorization_cache_application"}
	}
	application, err := newUserAnonymizeSessionApplication(pool, UserAnonymizeConsumerSelection{
		ID: userAnonymizeAuthorizationCacheConsumer, Contract: config.ConsumerContract, RetentionPolicyVersion: config.RetentionPolicyVersion,
	}, config.MaximumDuration, config.Completion.ReadUserAnonymizeAuthorizationCacheCompletion)
	if err != nil {
		return nil, identity.InvalidInputError{Field: "user_anonymize_authorization_cache_application"}
	}
	return &UserAnonymizeAuthorizationApplication{application: application, consumer: userAnonymizeAuthorizationCacheConsumer}, nil
}

// Apply records the original acknowledgement from trusted dispatch for this
// exact scope. It performs no cleanup, waiver or account terminalization.
func (s *UserAnonymizeAuthorizationApplication) Apply(ctx context.Context, scope UserAnonymizeCascadeScope) (AppliedUserAnonymizeAuthorization, error) {
	if s == nil || s.application == nil || !validSessionApplicationScope(ctx, scope) {
		return AppliedUserAnonymizeAuthorization{}, identity.InvalidInputError{Field: "user_anonymize_authorization_application_scope"}
	}
	result, err := s.application.apply(ctx, scope, s.consumer)
	if errors.Is(err, ErrUserAnonymizeSessionApplicationOutcomeUnknown) {
		return AppliedUserAnonymizeAuthorization{}, ErrUserAnonymizeAuthorizationApplicationOutcomeUnknown
	}
	return AppliedUserAnonymizeAuthorization(result), err
}

// Status returns the owner's original application without re-reading the
// native acknowledgement or conferring current account authority.
func (s *UserAnonymizeAuthorizationApplication) Status(ctx context.Context, scope UserAnonymizeCascadeScope) (AppliedUserAnonymizeAuthorization, error) {
	if s == nil || s.application == nil || !validSessionApplicationScope(ctx, scope) {
		return AppliedUserAnonymizeAuthorization{}, identity.InvalidInputError{Field: "user_anonymize_authorization_application_scope"}
	}
	result, err := s.application.status(ctx, scope, s.consumer)
	if errors.Is(err, ErrUserAnonymizeSessionApplicationAbsent) {
		return AppliedUserAnonymizeAuthorization{}, ErrUserAnonymizeAuthorizationApplicationAbsent
	}
	return AppliedUserAnonymizeAuthorization(result), err
}

const insertUserAnonymizeAuthorizationApplicationSQL = insertAnonymizeSessionApplicationPrefix + userAnonymizeAuthorizationConsumer + insertAnonymizeSessionApplicationSuffix
const readUserAnonymizeAuthorizationApplicationSQL = readAnonymizeSessionApplicationPrefix + userAnonymizeAuthorizationConsumer + readAnonymizeSessionApplicationSuffix
const insertUserAnonymizeAuthorizationCacheApplicationSQL = insertAnonymizeSessionApplicationPrefix + userAnonymizeAuthorizationCacheConsumer + insertAnonymizeSessionApplicationSuffix
const readUserAnonymizeAuthorizationCacheApplicationSQL = readAnonymizeSessionApplicationPrefix + userAnonymizeAuthorizationCacheConsumer + readAnonymizeSessionApplicationSuffix

// validUserAnonymizeAuthorizationApplicationAcknowledgement accepts only the
// single Applied checkpoint Erase writes.
func validUserAnonymizeAuthorizationApplicationAcknowledgement(ack identity.LifecycleAcknowledgementV1, scope UserAnonymizeCascadeScope, admission UserAnonymizeConsumerAdmission, contractVersion uint32) bool {
	if !matchingUserAnonymizeApplicationAcknowledgement(ack, scope, admission, contractVersion, userAnonymizeAuthorizationConsumer) {
		return false
	}
	r := ack.Record()
	return r.CheckpointVersion == 1 && r.MutationVersion == 1 && r.Status == identity.LifecycleAcknowledgementApplied
}

// validUserAnonymizeAuthorizationCacheApplicationAcknowledgement accepts only
// the cited NotApplicable checkpoint.
func validUserAnonymizeAuthorizationCacheApplicationAcknowledgement(ack identity.LifecycleAcknowledgementV1, scope UserAnonymizeCascadeScope, admission UserAnonymizeConsumerAdmission, contractVersion uint32) bool {
	if !matchingUserAnonymizeApplicationAcknowledgement(ack, scope, admission, contractVersion, userAnonymizeAuthorizationCacheConsumer) {
		return false
	}
	r := ack.Record()
	return r.CheckpointVersion == 1 && r.MutationVersion == 1 && r.Status == identity.LifecycleAcknowledgementNotApplicable
}
