package postgres

import (
	"context"
	"errors"
	"time"

	identity "github.com/faustbrian/go-identity"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
)

const (
	userAnonymizeAppliedAPIKeyConsumer      = "identity/apikey"
	userAnonymizeAppliedAPIKeyCacheConsumer = "identity/apikey/valkey"
)

// ErrUserAnonymizeAPIKeyApplicationAbsent means there is no recorded owner
// application for the exact scope. It is not proof of absent keys.
var ErrUserAnonymizeAPIKeyApplicationAbsent = errors.New("identity/postgres: API-key anonymization application absent")

// ErrUserAnonymizeAPIKeyApplicationOutcomeUnknown means the primary did not
// confirm the commit. Read Status or retry the exact original scope.
var ErrUserAnonymizeAPIKeyApplicationOutcomeUnknown = errors.New("identity/postgres: API-key anonymization application outcome unknown")

// UserAnonymizeAPIKeyCompletionSource is the trusted same-primary API-key
// store (apikey/postgres UserAnonymization). It authenticates its original
// acknowledgement inside the supplied transaction and never finishes it.
// It wraps ErrUserAnonymizeCompletionPending while nothing is recorded yet.
type UserAnonymizeAPIKeyCompletionSource interface {
	ReadUserAnonymizeAPIKeyCompletion(context.Context, pgx.Tx, UserAnonymizeCascadeScope) (identity.LifecycleAcknowledgementV1, error)
}

// UserAnonymizeAPIKeyCacheCompletionSource is the same store's source for the
// identity/apikey/valkey consumer. It wraps ErrUserAnonymizeCompletionPending
// while nothing is recorded yet.
type UserAnonymizeAPIKeyCacheCompletionSource interface {
	ReadUserAnonymizeAPIKeyCacheCompletion(context.Context, pgx.Tx, UserAnonymizeCascadeScope) (identity.LifecycleAcknowledgementV1, error)
}

// UserAnonymizeAPIKeyApplicationConfig pins one API-key consumer contract and
// retention revision to the selected native store.
type UserAnonymizeAPIKeyApplicationConfig struct {
	ConsumerContract       StatusConsumerContract
	RetentionPolicyVersion uint64
	MaximumDuration        time.Duration
	Completion             UserAnonymizeAPIKeyCompletionSource
}

// UserAnonymizeAPIKeyCacheApplicationConfig pins the identity/apikey/valkey
// contract and retention revision.
type UserAnonymizeAPIKeyCacheApplicationConfig struct {
	ConsumerContract       StatusConsumerContract
	RetentionPolicyVersion uint64
	MaximumDuration        time.Duration
	Completion             UserAnonymizeAPIKeyCacheCompletionSource
}

// AppliedUserAnonymizeAPIKey is the owner's record of one original API-key
// acknowledgement. It is not a new acknowledgement or a terminal receipt.
type AppliedUserAnonymizeAPIKey struct {
	AcknowledgementDigest [32]byte
	EvidenceKeyVersion    uint32
	AppliedAt             time.Time
}

// UserAnonymizeAPIKeyApplication records closure of identity/apikey: every
// key the user owns revoked with Name and Metadata blanked and its command
// evidence removed (Applied), or no key ever owned (NotApplicable).
type UserAnonymizeAPIKeyApplication struct {
	application *UserAnonymizeSessionApplication
	consumer    string
}

// NewUserAnonymizeAPIKeyApplication selects the trusted API-key store without
// I/O. Install the owner application migrations before use.
func NewUserAnonymizeAPIKeyApplication(pool *database.Pool, config UserAnonymizeAPIKeyApplicationConfig) (*UserAnonymizeAPIKeyApplication, error) {
	if nilQueryDependency(config.Completion) {
		return nil, identity.InvalidInputError{Field: "user_anonymize_apikey_application"}
	}
	application, err := newUserAnonymizeSessionApplication(pool, UserAnonymizeConsumerSelection{
		ID: userAnonymizeAppliedAPIKeyConsumer, Contract: config.ConsumerContract, RetentionPolicyVersion: config.RetentionPolicyVersion,
	}, config.MaximumDuration, config.Completion.ReadUserAnonymizeAPIKeyCompletion)
	if err != nil {
		return nil, identity.InvalidInputError{Field: "user_anonymize_apikey_application"}
	}
	return &UserAnonymizeAPIKeyApplication{application: application, consumer: userAnonymizeAppliedAPIKeyConsumer}, nil
}

// NewUserAnonymizeAPIKeyCacheApplication selects the identity/apikey/valkey
// application. Its not-applicable rule: the API-key positive projection holds
// no user-supplied data, only the opaque user ID in envelope-sealed entries
// that expire at their bounded ValidUntil, and each entry is bound to its
// key's authority version, so a revoked key's cached principal is refused at
// its next use by that version fence. It accepts only NotApplicable.
func NewUserAnonymizeAPIKeyCacheApplication(pool *database.Pool, config UserAnonymizeAPIKeyCacheApplicationConfig) (*UserAnonymizeAPIKeyApplication, error) {
	if nilQueryDependency(config.Completion) {
		return nil, identity.InvalidInputError{Field: "user_anonymize_apikey_cache_application"}
	}
	application, err := newUserAnonymizeSessionApplication(pool, UserAnonymizeConsumerSelection{
		ID: userAnonymizeAppliedAPIKeyCacheConsumer, Contract: config.ConsumerContract, RetentionPolicyVersion: config.RetentionPolicyVersion,
	}, config.MaximumDuration, config.Completion.ReadUserAnonymizeAPIKeyCacheCompletion)
	if err != nil {
		return nil, identity.InvalidInputError{Field: "user_anonymize_apikey_cache_application"}
	}
	return &UserAnonymizeAPIKeyApplication{application: application, consumer: userAnonymizeAppliedAPIKeyCacheConsumer}, nil
}

// Apply records the original acknowledgement from trusted dispatch for this
// exact scope. It performs no cleanup, waiver or account terminalization.
func (s *UserAnonymizeAPIKeyApplication) Apply(ctx context.Context, scope UserAnonymizeCascadeScope) (AppliedUserAnonymizeAPIKey, error) {
	if s == nil || s.application == nil || !validSessionApplicationScope(ctx, scope) {
		return AppliedUserAnonymizeAPIKey{}, identity.InvalidInputError{Field: "user_anonymize_apikey_application_scope"}
	}
	result, err := s.application.apply(ctx, scope, s.consumer)
	if errors.Is(err, ErrUserAnonymizeSessionApplicationOutcomeUnknown) {
		return AppliedUserAnonymizeAPIKey{}, ErrUserAnonymizeAPIKeyApplicationOutcomeUnknown
	}
	return AppliedUserAnonymizeAPIKey(result), err
}

// Status returns the owner's original application without re-reading the
// native acknowledgement or conferring current account authority.
func (s *UserAnonymizeAPIKeyApplication) Status(ctx context.Context, scope UserAnonymizeCascadeScope) (AppliedUserAnonymizeAPIKey, error) {
	if s == nil || s.application == nil || !validSessionApplicationScope(ctx, scope) {
		return AppliedUserAnonymizeAPIKey{}, identity.InvalidInputError{Field: "user_anonymize_apikey_application_scope"}
	}
	result, err := s.application.status(ctx, scope, s.consumer)
	if errors.Is(err, ErrUserAnonymizeSessionApplicationAbsent) {
		return AppliedUserAnonymizeAPIKey{}, ErrUserAnonymizeAPIKeyApplicationAbsent
	}
	return AppliedUserAnonymizeAPIKey(result), err
}

const insertUserAnonymizeAPIKeyApplicationSQL = insertAnonymizeSessionApplicationPrefix + userAnonymizeAppliedAPIKeyConsumer + insertAnonymizeSessionApplicationSuffix
const readUserAnonymizeAPIKeyApplicationSQL = readAnonymizeSessionApplicationPrefix + userAnonymizeAppliedAPIKeyConsumer + readAnonymizeSessionApplicationSuffix
const insertUserAnonymizeAPIKeyCacheApplicationSQL = insertAnonymizeSessionApplicationPrefix + userAnonymizeAppliedAPIKeyCacheConsumer + insertAnonymizeSessionApplicationSuffix
const readUserAnonymizeAPIKeyCacheApplicationSQL = readAnonymizeSessionApplicationPrefix + userAnonymizeAppliedAPIKeyCacheConsumer + readAnonymizeSessionApplicationSuffix

// validUserAnonymizeAPIKeyApplicationAcknowledgement accepts the single
// checkpoint the API-key store writes: Applied, or NotApplicable when the
// user never owned a key.
func validUserAnonymizeAPIKeyApplicationAcknowledgement(ack identity.LifecycleAcknowledgementV1, scope UserAnonymizeCascadeScope, admission UserAnonymizeConsumerAdmission, contractVersion uint32) bool {
	if !matchingUserAnonymizeApplicationAcknowledgement(ack, scope, admission, contractVersion, userAnonymizeAppliedAPIKeyConsumer) {
		return false
	}
	r := ack.Record()
	return r.CheckpointVersion == 1 && r.MutationVersion == 1 && (r.Status == identity.LifecycleAcknowledgementApplied || r.Status == identity.LifecycleAcknowledgementNotApplicable)
}

// validUserAnonymizeAPIKeyCacheApplicationAcknowledgement accepts only the
// cited NotApplicable checkpoint.
func validUserAnonymizeAPIKeyCacheApplicationAcknowledgement(ack identity.LifecycleAcknowledgementV1, scope UserAnonymizeCascadeScope, admission UserAnonymizeConsumerAdmission, contractVersion uint32) bool {
	if !matchingUserAnonymizeApplicationAcknowledgement(ack, scope, admission, contractVersion, userAnonymizeAppliedAPIKeyCacheConsumer) {
		return false
	}
	r := ack.Record()
	return r.CheckpointVersion == 1 && r.MutationVersion == 1 && r.Status == identity.LifecycleAcknowledgementNotApplicable
}
