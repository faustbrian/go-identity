package postgres

import (
	"context"
	"errors"
	"time"

	identity "github.com/faustbrian/go-identity"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
)

const userAnonymizeAppliedOTPConsumer = "identity/otp"

// ErrUserAnonymizeOTPApplicationAbsent means there is no recorded owner
// application for the exact scope. It is not proof of absent OTP state.
var ErrUserAnonymizeOTPApplicationAbsent = errors.New("identity/postgres: OTP anonymization application absent")

// ErrUserAnonymizeOTPApplicationOutcomeUnknown means the primary did not
// confirm the commit. Read Status or retry the exact original scope.
var ErrUserAnonymizeOTPApplicationOutcomeUnknown = errors.New("identity/postgres: OTP anonymization application outcome unknown")

// UserAnonymizeOTPCompletionSource is the trusted same-primary OTP
// lifecycle owner. It authenticates its original durable checkpoint inside the
// supplied transaction; it must not close that transaction, erase data, or sign
// again.
// It wraps ErrUserAnonymizeCompletionPending while nothing is recorded yet.
type UserAnonymizeOTPCompletionSource interface {
	ReadUserAnonymizeOTPCompletion(context.Context, pgx.Tx, UserAnonymizeCascadeScope) (identity.LifecycleAcknowledgementV1, error)
}

// UserAnonymizeOTPApplicationConfig pins the original OTP contract and
// retention revision to the selected native lifecycle owner.
type UserAnonymizeOTPApplicationConfig struct {
	ConsumerContract       StatusConsumerContract
	RetentionPolicyVersion uint64
	MaximumDuration        time.Duration
	Completion             UserAnonymizeOTPCompletionSource
}

// AppliedUserAnonymizeOTP is the owner's record of one original OTP
// acknowledgement. It is not a new acknowledgement or a terminal receipt.
type AppliedUserAnonymizeOTP struct {
	AcknowledgementDigest [32]byte
	EvidenceKeyVersion    uint32
	AppliedAt             time.Time
}

// UserAnonymizeOTPApplication records closure of the OTP consumer only.
type UserAnonymizeOTPApplication struct {
	application *UserAnonymizeSessionApplication
}

// NewUserAnonymizeOTPApplication selects a trusted OTP lifecycle owner
// without I/O. Install the owner application migrations before use.
func NewUserAnonymizeOTPApplication(pool *database.Pool, config UserAnonymizeOTPApplicationConfig) (*UserAnonymizeOTPApplication, error) {
	if nilQueryDependency(config.Completion) {
		return nil, identity.InvalidInputError{Field: "user_anonymize_otp_application"}
	}
	application, err := newUserAnonymizeSessionApplication(pool, UserAnonymizeConsumerSelection{
		ID: userAnonymizeAppliedOTPConsumer, Contract: config.ConsumerContract, RetentionPolicyVersion: config.RetentionPolicyVersion,
	}, config.MaximumDuration, config.Completion.ReadUserAnonymizeOTPCompletion)
	if err != nil {
		return nil, identity.InvalidInputError{Field: "user_anonymize_otp_application"}
	}
	return &UserAnonymizeOTPApplication{application: application}, nil
}

// Apply records the original OTP acknowledgement from trusted dispatch for
// this exact scope. A later hold does not erase the earlier committed receipt.
// Apply performs no retirement, cleanup, waiver or account terminalization.
func (s *UserAnonymizeOTPApplication) Apply(ctx context.Context, scope UserAnonymizeCascadeScope) (AppliedUserAnonymizeOTP, error) {
	if s == nil || s.application == nil || !validSessionApplicationScope(ctx, scope) {
		return AppliedUserAnonymizeOTP{}, identity.InvalidInputError{Field: "user_anonymize_otp_application_scope"}
	}
	result, err := s.application.apply(ctx, scope, userAnonymizeAppliedOTPConsumer)
	if errors.Is(err, ErrUserAnonymizeSessionApplicationOutcomeUnknown) {
		return AppliedUserAnonymizeOTP{}, ErrUserAnonymizeOTPApplicationOutcomeUnknown
	}
	return AppliedUserAnonymizeOTP(result), err
}

// Status returns the owner's original application without re-reading the
// native checkpoint or conferring current account authority.
func (s *UserAnonymizeOTPApplication) Status(ctx context.Context, scope UserAnonymizeCascadeScope) (AppliedUserAnonymizeOTP, error) {
	if s == nil || s.application == nil || !validSessionApplicationScope(ctx, scope) {
		return AppliedUserAnonymizeOTP{}, identity.InvalidInputError{Field: "user_anonymize_otp_application_scope"}
	}
	result, err := s.application.status(ctx, scope, userAnonymizeAppliedOTPConsumer)
	if errors.Is(err, ErrUserAnonymizeSessionApplicationAbsent) {
		return AppliedUserAnonymizeOTP{}, ErrUserAnonymizeOTPApplicationAbsent
	}
	return AppliedUserAnonymizeOTP(result), err
}

const insertUserAnonymizeOTPApplicationSQL = insertAnonymizeSessionApplicationPrefix + userAnonymizeAppliedOTPConsumer + insertAnonymizeSessionApplicationSuffix
const readUserAnonymizeOTPApplicationSQL = readAnonymizeSessionApplicationPrefix + userAnonymizeAppliedOTPConsumer + readAnonymizeSessionApplicationSuffix

// The native OTP checkpoint is version 1 of one exact erasure: applied when it
// revoked or erased challenges or deleted subject lockouts, not-applicable only
// as proved absence of any of them.
func validUserAnonymizeOTPApplicationAcknowledgement(ack identity.LifecycleAcknowledgementV1, scope UserAnonymizeCascadeScope, admission UserAnonymizeConsumerAdmission, contractVersion uint32) bool {
	if !matchingUserAnonymizeApplicationAcknowledgement(ack, scope, admission, contractVersion, userAnonymizeAppliedOTPConsumer) {
		return false
	}
	r := ack.Record()
	return r.CheckpointVersion == 1 && r.MutationVersion == 1 &&
		(r.Status == identity.LifecycleAcknowledgementApplied || r.Status == identity.LifecycleAcknowledgementNotApplicable)
}
