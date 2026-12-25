package postgres

import (
	"context"
	"errors"
	"time"

	identity "github.com/faustbrian/go-identity"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
)

const userAnonymizeAppliedPhoneConsumer = "identity/phone"

// ErrUserAnonymizePhoneApplicationAbsent means there is no recorded owner
// application for the exact scope. It is not proof of absent phone.
var ErrUserAnonymizePhoneApplicationAbsent = errors.New("identity/postgres: phone anonymization application absent")

// ErrUserAnonymizePhoneApplicationOutcomeUnknown means the primary did not
// confirm the commit. Read Status or retry the exact original scope.
var ErrUserAnonymizePhoneApplicationOutcomeUnknown = errors.New("identity/postgres: phone anonymization application outcome unknown")

// UserAnonymizePhoneCompletionSource is the trusted same-primary phone
// lifecycle owner. It authenticates its original durable checkpoint inside the
// supplied transaction; it must not close that transaction, erase data, or sign
// again.
// It wraps ErrUserAnonymizeCompletionPending while nothing is recorded yet.
type UserAnonymizePhoneCompletionSource interface {
	ReadUserAnonymizePhoneCompletion(context.Context, pgx.Tx, UserAnonymizeCascadeScope) (identity.LifecycleAcknowledgementV1, error)
}

// UserAnonymizePhoneApplicationConfig pins the original phone contract and
// retention revision to the selected native lifecycle owner.
type UserAnonymizePhoneApplicationConfig struct {
	ConsumerContract       StatusConsumerContract
	RetentionPolicyVersion uint64
	MaximumDuration        time.Duration
	Completion             UserAnonymizePhoneCompletionSource
}

// AppliedUserAnonymizePhone is the owner's record of one original phone
// acknowledgement. It is not a new acknowledgement or a terminal receipt.
type AppliedUserAnonymizePhone struct {
	AcknowledgementDigest [32]byte
	EvidenceKeyVersion    uint32
	AppliedAt             time.Time
}

// UserAnonymizePhoneApplication records closure of the phone consumer only.
type UserAnonymizePhoneApplication struct {
	application *UserAnonymizeSessionApplication
}

// NewUserAnonymizePhoneApplication selects a trusted phone lifecycle owner
// without I/O. Install the owner application migrations before use.
func NewUserAnonymizePhoneApplication(pool *database.Pool, config UserAnonymizePhoneApplicationConfig) (*UserAnonymizePhoneApplication, error) {
	if nilQueryDependency(config.Completion) {
		return nil, identity.InvalidInputError{Field: "user_anonymize_phone_application"}
	}
	application, err := newUserAnonymizeSessionApplication(pool, UserAnonymizeConsumerSelection{
		ID: userAnonymizeAppliedPhoneConsumer, Contract: config.ConsumerContract, RetentionPolicyVersion: config.RetentionPolicyVersion,
	}, config.MaximumDuration, config.Completion.ReadUserAnonymizePhoneCompletion)
	if err != nil {
		return nil, identity.InvalidInputError{Field: "user_anonymize_phone_application"}
	}
	return &UserAnonymizePhoneApplication{application: application}, nil
}

// Apply records the original phone acknowledgement from trusted dispatch for
// this exact scope. A later hold does not erase the earlier committed receipt.
// Apply performs no retirement, cleanup, waiver or account terminalization.
func (s *UserAnonymizePhoneApplication) Apply(ctx context.Context, scope UserAnonymizeCascadeScope) (AppliedUserAnonymizePhone, error) {
	if s == nil || s.application == nil || !validSessionApplicationScope(ctx, scope) {
		return AppliedUserAnonymizePhone{}, identity.InvalidInputError{Field: "user_anonymize_phone_application_scope"}
	}
	result, err := s.application.apply(ctx, scope, userAnonymizeAppliedPhoneConsumer)
	if errors.Is(err, ErrUserAnonymizeSessionApplicationOutcomeUnknown) {
		return AppliedUserAnonymizePhone{}, ErrUserAnonymizePhoneApplicationOutcomeUnknown
	}
	return AppliedUserAnonymizePhone(result), err
}

// Status returns the owner's original application without re-reading the
// native checkpoint or conferring current account authority.
func (s *UserAnonymizePhoneApplication) Status(ctx context.Context, scope UserAnonymizeCascadeScope) (AppliedUserAnonymizePhone, error) {
	if s == nil || s.application == nil || !validSessionApplicationScope(ctx, scope) {
		return AppliedUserAnonymizePhone{}, identity.InvalidInputError{Field: "user_anonymize_phone_application_scope"}
	}
	result, err := s.application.status(ctx, scope, userAnonymizeAppliedPhoneConsumer)
	if errors.Is(err, ErrUserAnonymizeSessionApplicationAbsent) {
		return AppliedUserAnonymizePhone{}, ErrUserAnonymizePhoneApplicationAbsent
	}
	return AppliedUserAnonymizePhone(result), err
}

const insertUserAnonymizePhoneApplicationSQL = insertAnonymizeSessionApplicationPrefix + userAnonymizeAppliedPhoneConsumer + insertAnonymizeSessionApplicationSuffix
const readUserAnonymizePhoneApplicationSQL = readAnonymizeSessionApplicationPrefix + userAnonymizeAppliedPhoneConsumer + readAnonymizeSessionApplicationSuffix

// The native phone checkpoint is version 1 of one exact erasure: applied when
// it retired numbers or reduced verification history, not-applicable only as
// proved absence of any phone state.
func validUserAnonymizePhoneApplicationAcknowledgement(ack identity.LifecycleAcknowledgementV1, scope UserAnonymizeCascadeScope, admission UserAnonymizeConsumerAdmission, contractVersion uint32) bool {
	if !matchingUserAnonymizeApplicationAcknowledgement(ack, scope, admission, contractVersion, userAnonymizeAppliedPhoneConsumer) {
		return false
	}
	r := ack.Record()
	return r.CheckpointVersion == 1 && r.MutationVersion == 1 &&
		(r.Status == identity.LifecycleAcknowledgementApplied || r.Status == identity.LifecycleAcknowledgementNotApplicable)
}
