package postgres

import (
	"context"
	"errors"
	"time"

	identity "github.com/faustbrian/go-identity"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
)

const userAnonymizeAppliedImpersonationConsumer = "identity/impersonation"

// ErrUserAnonymizeImpersonationApplicationAbsent means there is no recorded owner
// application for the exact scope. It is not proof that reasons were erased.
var ErrUserAnonymizeImpersonationApplicationAbsent = errors.New("identity/postgres: impersonation anonymization application absent")

// ErrUserAnonymizeImpersonationApplicationOutcomeUnknown means the primary did not
// confirm the commit. Read Status or retry the exact original scope.
var ErrUserAnonymizeImpersonationApplicationOutcomeUnknown = errors.New("identity/postgres: impersonation anonymization application outcome unknown")

// UserAnonymizeImpersonationCompletionSource is the trusted same-primary
// impersonation store (impersonation/postgres UserAnonymizeReasonContributor).
// Inside the supplied transaction, which it does not own, it authenticates the
// already durable signed acknowledgement for the exact scope and frozen
// contract; it must not sign again or erase reasons.
// It wraps ErrUserAnonymizeCompletionPending while nothing is recorded yet.
type UserAnonymizeImpersonationCompletionSource interface {
	ReadUserAnonymizeReasonCompletion(context.Context, pgx.Tx, UserAnonymizeCascadeScope) (identity.LifecycleAcknowledgementV1, error)
}

// UserAnonymizeImpersonationApplicationConfig pins the original impersonation contract and
// retention revision to the selected native store.
type UserAnonymizeImpersonationApplicationConfig struct {
	ConsumerContract       StatusConsumerContract
	RetentionPolicyVersion uint64
	MaximumDuration        time.Duration
	Completion             UserAnonymizeImpersonationCompletionSource
}

// AppliedUserAnonymizeImpersonation is the owner's record of one original impersonation
// acknowledgement. It is not a new acknowledgement or a terminal receipt.
type AppliedUserAnonymizeImpersonation struct {
	AcknowledgementDigest [32]byte
	EvidenceKeyVersion    uint32
	AppliedAt             time.Time
}

// UserAnonymizeImpersonationApplication records closure of the identity/impersonation consumer only.
type UserAnonymizeImpersonationApplication struct {
	application *UserAnonymizeSessionApplication
}

// NewUserAnonymizeImpersonationApplication selects a trusted impersonation store without I/O.
// Install the owner application migrations, including the supported-owner
// widening that admits "identity/impersonation", before use.
func NewUserAnonymizeImpersonationApplication(pool *database.Pool, config UserAnonymizeImpersonationApplicationConfig) (*UserAnonymizeImpersonationApplication, error) {
	if nilQueryDependency(config.Completion) {
		return nil, identity.InvalidInputError{Field: "user_anonymize_impersonation_application"}
	}
	application, err := newUserAnonymizeSessionApplication(pool, UserAnonymizeConsumerSelection{
		ID: userAnonymizeAppliedImpersonationConsumer, Contract: config.ConsumerContract, RetentionPolicyVersion: config.RetentionPolicyVersion,
	}, config.MaximumDuration, config.Completion.ReadUserAnonymizeReasonCompletion)
	if err != nil {
		return nil, identity.InvalidInputError{Field: "user_anonymize_impersonation_application"}
	}
	return &UserAnonymizeImpersonationApplication{application: application}, nil
}

// Apply records the original impersonation acknowledgement from trusted dispatch for
// this exact scope. It performs no erasure, waiver or account terminalization.
func (s *UserAnonymizeImpersonationApplication) Apply(ctx context.Context, scope UserAnonymizeCascadeScope) (AppliedUserAnonymizeImpersonation, error) {
	if s == nil || s.application == nil || !validSessionApplicationScope(ctx, scope) {
		return AppliedUserAnonymizeImpersonation{}, identity.InvalidInputError{Field: "user_anonymize_impersonation_application_scope"}
	}
	result, err := s.application.apply(ctx, scope, userAnonymizeAppliedImpersonationConsumer)
	if errors.Is(err, ErrUserAnonymizeSessionApplicationOutcomeUnknown) {
		return AppliedUserAnonymizeImpersonation{}, ErrUserAnonymizeImpersonationApplicationOutcomeUnknown
	}
	return AppliedUserAnonymizeImpersonation(result), err
}

// Status returns the owner's original application without re-reading the
// native receipt or conferring current account authority.
func (s *UserAnonymizeImpersonationApplication) Status(ctx context.Context, scope UserAnonymizeCascadeScope) (AppliedUserAnonymizeImpersonation, error) {
	if s == nil || s.application == nil || !validSessionApplicationScope(ctx, scope) {
		return AppliedUserAnonymizeImpersonation{}, identity.InvalidInputError{Field: "user_anonymize_impersonation_application_scope"}
	}
	result, err := s.application.status(ctx, scope, userAnonymizeAppliedImpersonationConsumer)
	if errors.Is(err, ErrUserAnonymizeSessionApplicationAbsent) {
		return AppliedUserAnonymizeImpersonation{}, ErrUserAnonymizeImpersonationApplicationAbsent
	}
	return AppliedUserAnonymizeImpersonation(result), err
}

const insertUserAnonymizeImpersonationApplicationSQL = insertAnonymizeSessionApplicationPrefix + userAnonymizeAppliedImpersonationConsumer + insertAnonymizeSessionApplicationSuffix
const readUserAnonymizeImpersonationApplicationSQL = readAnonymizeSessionApplicationPrefix + userAnonymizeAppliedImpersonationConsumer + readAnonymizeSessionApplicationSuffix

func validUserAnonymizeImpersonationApplicationAcknowledgement(ack identity.LifecycleAcknowledgementV1, scope UserAnonymizeCascadeScope, admission UserAnonymizeConsumerAdmission, contractVersion uint32) bool {
	if !matchingUserAnonymizeApplicationAcknowledgement(ack, scope, admission, contractVersion, userAnonymizeAppliedImpersonationConsumer) {
		return false
	}
	r := ack.Record()
	if r.CheckpointVersion != 1 || r.MutationVersion != 1 {
		return false
	}
	// Applied means impersonation/postgres erased the reasons of every grant
	// naming the user, each only once terminal and unheld, in the transaction
	// that signed the acknowledgement. Not-applicable is signed only when the
	// user named no grant at all (user_anonymize_reason.go participant check).
	return r.Status == identity.LifecycleAcknowledgementApplied ||
		r.Status == identity.LifecycleAcknowledgementNotApplicable
}
