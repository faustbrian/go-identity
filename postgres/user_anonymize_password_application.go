package postgres

import (
	"context"
	"errors"
	"time"

	identity "github.com/faustbrian/go-identity"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
)

const userAnonymizeAppliedPasswordConsumer = "identity/password"

// ErrUserAnonymizePasswordApplicationAbsent means there is no recorded owner
// application for the exact scope. It is not proof of absent password material.
var ErrUserAnonymizePasswordApplicationAbsent = errors.New("identity/postgres: password anonymization application absent")

// ErrUserAnonymizePasswordApplicationOutcomeUnknown means the primary did not
// confirm the commit. Read Status or retry the exact original scope.
var ErrUserAnonymizePasswordApplicationOutcomeUnknown = errors.New("identity/postgres: password anonymization application outcome unknown")

// UserAnonymizePasswordCompletionSource is the trusted same-primary Password
// owner (password/postgres AnonymizedPasswordCompletion). It authenticates its original durable checkpoint inside the
// supplied transaction; it must not close that transaction, erase data, or sign
// again.
// It wraps ErrUserAnonymizeCompletionPending while nothing is recorded yet.
type UserAnonymizePasswordCompletionSource interface {
	ReadUserAnonymizePasswordCompletion(context.Context, pgx.Tx, UserAnonymizeCascadeScope) (identity.LifecycleAcknowledgementV1, error)
}

// UserAnonymizePasswordApplicationConfig pins the original Password contract
// and retention revision to the selected native owner.
type UserAnonymizePasswordApplicationConfig struct {
	ConsumerContract       StatusConsumerContract
	RetentionPolicyVersion uint64
	MaximumDuration        time.Duration
	Completion             UserAnonymizePasswordCompletionSource
}

// AppliedUserAnonymizePassword is the owner's record of one original Password
// acknowledgement. It is not a new acknowledgement or a terminal receipt.
type AppliedUserAnonymizePassword struct {
	AcknowledgementDigest [32]byte
	EvidenceKeyVersion    uint32
	AppliedAt             time.Time
}

// UserAnonymizePasswordApplication records closure of the Password consumer
// only.
type UserAnonymizePasswordApplication struct {
	application *UserAnonymizeSessionApplication
}

// NewUserAnonymizePasswordApplication selects a trusted Password owner
// without I/O. Install the owner application migrations before use.
func NewUserAnonymizePasswordApplication(pool *database.Pool, config UserAnonymizePasswordApplicationConfig) (*UserAnonymizePasswordApplication, error) {
	if nilQueryDependency(config.Completion) {
		return nil, identity.InvalidInputError{Field: "user_anonymize_password_application"}
	}
	application, err := newUserAnonymizeSessionApplication(pool, UserAnonymizeConsumerSelection{
		ID: userAnonymizeAppliedPasswordConsumer, Contract: config.ConsumerContract, RetentionPolicyVersion: config.RetentionPolicyVersion,
	}, config.MaximumDuration, config.Completion.ReadUserAnonymizePasswordCompletion)
	if err != nil {
		return nil, identity.InvalidInputError{Field: "user_anonymize_password_application"}
	}
	return &UserAnonymizePasswordApplication{application: application}, nil
}

// Apply records the original Password acknowledgement from trusted dispatch for
// this exact scope. A later hold does not erase the earlier committed receipt.
// Apply performs no retirement, cleanup, waiver or account terminalization.
func (s *UserAnonymizePasswordApplication) Apply(ctx context.Context, scope UserAnonymizeCascadeScope) (AppliedUserAnonymizePassword, error) {
	if s == nil || s.application == nil || !validSessionApplicationScope(ctx, scope) {
		return AppliedUserAnonymizePassword{}, identity.InvalidInputError{Field: "user_anonymize_password_application_scope"}
	}
	result, err := s.application.apply(ctx, scope, userAnonymizeAppliedPasswordConsumer)
	if errors.Is(err, ErrUserAnonymizeSessionApplicationOutcomeUnknown) {
		return AppliedUserAnonymizePassword{}, ErrUserAnonymizePasswordApplicationOutcomeUnknown
	}
	return AppliedUserAnonymizePassword(result), err
}

// Status returns the owner's original application without re-reading the
// native checkpoint or conferring current account authority.
func (s *UserAnonymizePasswordApplication) Status(ctx context.Context, scope UserAnonymizeCascadeScope) (AppliedUserAnonymizePassword, error) {
	if s == nil || s.application == nil || !validSessionApplicationScope(ctx, scope) {
		return AppliedUserAnonymizePassword{}, identity.InvalidInputError{Field: "user_anonymize_password_application_scope"}
	}
	result, err := s.application.status(ctx, scope, userAnonymizeAppliedPasswordConsumer)
	if errors.Is(err, ErrUserAnonymizeSessionApplicationAbsent) {
		return AppliedUserAnonymizePassword{}, ErrUserAnonymizePasswordApplicationAbsent
	}
	return AppliedUserAnonymizePassword(result), err
}

const insertUserAnonymizePasswordApplicationSQL = insertAnonymizeSessionApplicationPrefix + userAnonymizeAppliedPasswordConsumer + insertAnonymizeSessionApplicationSuffix
const readUserAnonymizePasswordApplicationSQL = readAnonymizeSessionApplicationPrefix + userAnonymizeAppliedPasswordConsumer + readAnonymizeSessionApplicationSuffix

// The Password checkpoint is version 1 of one exact completion, recorded only
// once its residue gate is clear: always applied, never not-applicable.
func validUserAnonymizePasswordApplicationAcknowledgement(ack identity.LifecycleAcknowledgementV1, scope UserAnonymizeCascadeScope, admission UserAnonymizeConsumerAdmission, contractVersion uint32) bool {
	return validUserAnonymizeApplicationAcknowledgement(ack, scope, admission, contractVersion, userAnonymizeAppliedPasswordConsumer) &&
		ack.Record().CheckpointVersion == 1 && ack.Record().MutationVersion == 1
}
