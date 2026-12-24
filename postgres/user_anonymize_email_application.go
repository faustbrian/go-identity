package postgres

import (
	"context"
	"errors"
	"time"

	identity "github.com/faustbrian/go-identity"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
)

const userAnonymizeAppliedEmailConsumer = "identity/email"

// ErrUserAnonymizeEmailApplicationAbsent means there is no recorded owner
// application for the exact scope. It is not proof of absent email.
var ErrUserAnonymizeEmailApplicationAbsent = errors.New("identity/postgres: email anonymization application absent")

// ErrUserAnonymizeEmailApplicationOutcomeUnknown means the primary did not
// confirm the commit. Read Status or retry the exact original scope.
var ErrUserAnonymizeEmailApplicationOutcomeUnknown = errors.New("identity/postgres: email anonymization application outcome unknown")

// UserAnonymizeEmailCompletionSource is the trusted same-primary email
// lifecycle owner. It authenticates its original durable checkpoint inside the
// supplied transaction; it must not close that transaction, erase data, or sign
// again.
// It wraps ErrUserAnonymizeCompletionPending while nothing is recorded yet.
type UserAnonymizeEmailCompletionSource interface {
	ReadUserAnonymizeEmailCompletion(context.Context, pgx.Tx, UserAnonymizeCascadeScope) (identity.LifecycleAcknowledgementV1, error)
}

// UserAnonymizeEmailApplicationConfig pins the original email contract and
// retention revision to the selected native lifecycle owner.
type UserAnonymizeEmailApplicationConfig struct {
	ConsumerContract       StatusConsumerContract
	RetentionPolicyVersion uint64
	MaximumDuration        time.Duration
	Completion             UserAnonymizeEmailCompletionSource
}

// AppliedUserAnonymizeEmail is the owner's record of one original email
// acknowledgement. It is not a new acknowledgement or a terminal receipt.
type AppliedUserAnonymizeEmail struct {
	AcknowledgementDigest [32]byte
	EvidenceKeyVersion    uint32
	AppliedAt             time.Time
}

// UserAnonymizeEmailApplication records closure of the email consumer only.
type UserAnonymizeEmailApplication struct {
	application *UserAnonymizeSessionApplication
}

// NewUserAnonymizeEmailApplication selects a trusted email lifecycle owner
// without I/O. Install the owner application migrations before use.
func NewUserAnonymizeEmailApplication(pool *database.Pool, config UserAnonymizeEmailApplicationConfig) (*UserAnonymizeEmailApplication, error) {
	if nilQueryDependency(config.Completion) {
		return nil, identity.InvalidInputError{Field: "user_anonymize_email_application"}
	}
	application, err := newUserAnonymizeSessionApplication(pool, UserAnonymizeConsumerSelection{
		ID: userAnonymizeAppliedEmailConsumer, Contract: config.ConsumerContract, RetentionPolicyVersion: config.RetentionPolicyVersion,
	}, config.MaximumDuration, config.Completion.ReadUserAnonymizeEmailCompletion)
	if err != nil {
		return nil, identity.InvalidInputError{Field: "user_anonymize_email_application"}
	}
	return &UserAnonymizeEmailApplication{application: application}, nil
}

// Apply records the original email acknowledgement from trusted dispatch for
// this exact scope. A later hold does not erase the earlier committed receipt.
// Apply performs no retirement, cleanup, waiver or account terminalization.
func (s *UserAnonymizeEmailApplication) Apply(ctx context.Context, scope UserAnonymizeCascadeScope) (AppliedUserAnonymizeEmail, error) {
	if s == nil || s.application == nil || !validSessionApplicationScope(ctx, scope) {
		return AppliedUserAnonymizeEmail{}, identity.InvalidInputError{Field: "user_anonymize_email_application_scope"}
	}
	result, err := s.application.apply(ctx, scope, userAnonymizeAppliedEmailConsumer)
	if errors.Is(err, ErrUserAnonymizeSessionApplicationOutcomeUnknown) {
		return AppliedUserAnonymizeEmail{}, ErrUserAnonymizeEmailApplicationOutcomeUnknown
	}
	return AppliedUserAnonymizeEmail(result), err
}

// Status returns the owner's original application without re-reading the
// native checkpoint or conferring current account authority.
func (s *UserAnonymizeEmailApplication) Status(ctx context.Context, scope UserAnonymizeCascadeScope) (AppliedUserAnonymizeEmail, error) {
	if s == nil || s.application == nil || !validSessionApplicationScope(ctx, scope) {
		return AppliedUserAnonymizeEmail{}, identity.InvalidInputError{Field: "user_anonymize_email_application_scope"}
	}
	result, err := s.application.status(ctx, scope, userAnonymizeAppliedEmailConsumer)
	if errors.Is(err, ErrUserAnonymizeSessionApplicationAbsent) {
		return AppliedUserAnonymizeEmail{}, ErrUserAnonymizeEmailApplicationAbsent
	}
	return AppliedUserAnonymizeEmail(result), err
}

const insertUserAnonymizeEmailApplicationSQL = insertAnonymizeSessionApplicationPrefix + userAnonymizeAppliedEmailConsumer + insertAnonymizeSessionApplicationSuffix
const readUserAnonymizeEmailApplicationSQL = readAnonymizeSessionApplicationPrefix + userAnonymizeAppliedEmailConsumer + readAnonymizeSessionApplicationSuffix

// The native email checkpoint is version 1 of one exact retired set: applied
// when it retired addresses, not-applicable only as proved absence of any.
func validUserAnonymizeEmailApplicationAcknowledgement(ack identity.LifecycleAcknowledgementV1, scope UserAnonymizeCascadeScope, admission UserAnonymizeConsumerAdmission, contractVersion uint32) bool {
	if !matchingUserAnonymizeApplicationAcknowledgement(ack, scope, admission, contractVersion, userAnonymizeAppliedEmailConsumer) {
		return false
	}
	r := ack.Record()
	return r.CheckpointVersion == 1 && r.MutationVersion == 1 &&
		(r.Status == identity.LifecycleAcknowledgementApplied || r.Status == identity.LifecycleAcknowledgementNotApplicable)
}
