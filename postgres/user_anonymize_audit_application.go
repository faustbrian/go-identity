package postgres

import (
	"context"
	"errors"
	"time"

	identity "github.com/faustbrian/go-identity"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
)

const userAnonymizeAppliedAuditConsumer = "audit"

// ErrUserAnonymizeAuditApplicationAbsent means there is no recorded owner
// application for the exact scope. It is not proof that free text was erased.
var ErrUserAnonymizeAuditApplicationAbsent = errors.New("identity/postgres: audit anonymization application absent")

// ErrUserAnonymizeAuditApplicationOutcomeUnknown means the primary did not
// confirm the commit. Read Status or retry the exact original scope.
var ErrUserAnonymizeAuditApplicationOutcomeUnknown = errors.New("identity/postgres: audit anonymization application outcome unknown")

// UserAnonymizeAuditCompletionSource is the trusted same-primary audit store
// (go-audit postgres UserAnonymizeAuditContributor). Inside the supplied
// transaction, which it does not own, it authenticates the already durable
// signed acknowledgement for the exact scope and frozen contract; it must not
// sign again or erase free text.
// It wraps ErrUserAnonymizeCompletionPending while nothing is recorded yet.
type UserAnonymizeAuditCompletionSource interface {
	ReadUserAnonymizeAuditCompletion(context.Context, pgx.Tx, UserAnonymizeCascadeScope) (identity.LifecycleAcknowledgementV1, error)
}

// UserAnonymizeAuditApplicationConfig pins the original audit contract and
// retention revision to the selected native store.
type UserAnonymizeAuditApplicationConfig struct {
	ConsumerContract       StatusConsumerContract
	RetentionPolicyVersion uint64
	MaximumDuration        time.Duration
	Completion             UserAnonymizeAuditCompletionSource
}

// AppliedUserAnonymizeAudit is the owner's record of one original audit
// acknowledgement. It is not a new acknowledgement or a terminal receipt.
type AppliedUserAnonymizeAudit struct {
	AcknowledgementDigest [32]byte
	EvidenceKeyVersion    uint32
	AppliedAt             time.Time
}

// UserAnonymizeAuditApplication records closure of the audit consumer only.
type UserAnonymizeAuditApplication struct {
	application *UserAnonymizeSessionApplication
}

// NewUserAnonymizeAuditApplication selects a trusted audit store without I/O.
// Install the owner application migrations, including the supported-owner
// widening that admits "audit", before use.
func NewUserAnonymizeAuditApplication(pool *database.Pool, config UserAnonymizeAuditApplicationConfig) (*UserAnonymizeAuditApplication, error) {
	if nilQueryDependency(config.Completion) {
		return nil, identity.InvalidInputError{Field: "user_anonymize_audit_application"}
	}
	application, err := newUserAnonymizeSessionApplication(pool, UserAnonymizeConsumerSelection{
		ID: userAnonymizeAppliedAuditConsumer, Contract: config.ConsumerContract, RetentionPolicyVersion: config.RetentionPolicyVersion,
	}, config.MaximumDuration, config.Completion.ReadUserAnonymizeAuditCompletion)
	if err != nil {
		return nil, identity.InvalidInputError{Field: "user_anonymize_audit_application"}
	}
	return &UserAnonymizeAuditApplication{application: application}, nil
}

// Apply records the original audit acknowledgement from trusted dispatch for
// this exact scope. It performs no erasure, waiver or account terminalization.
func (s *UserAnonymizeAuditApplication) Apply(ctx context.Context, scope UserAnonymizeCascadeScope) (AppliedUserAnonymizeAudit, error) {
	if s == nil || s.application == nil || !validSessionApplicationScope(ctx, scope) {
		return AppliedUserAnonymizeAudit{}, identity.InvalidInputError{Field: "user_anonymize_audit_application_scope"}
	}
	result, err := s.application.apply(ctx, scope, userAnonymizeAppliedAuditConsumer)
	if errors.Is(err, ErrUserAnonymizeSessionApplicationOutcomeUnknown) {
		return AppliedUserAnonymizeAudit{}, ErrUserAnonymizeAuditApplicationOutcomeUnknown
	}
	return AppliedUserAnonymizeAudit(result), err
}

// Status returns the owner's original application without re-reading the
// native receipt or conferring current account authority.
func (s *UserAnonymizeAuditApplication) Status(ctx context.Context, scope UserAnonymizeCascadeScope) (AppliedUserAnonymizeAudit, error) {
	if s == nil || s.application == nil || !validSessionApplicationScope(ctx, scope) {
		return AppliedUserAnonymizeAudit{}, identity.InvalidInputError{Field: "user_anonymize_audit_application_scope"}
	}
	result, err := s.application.status(ctx, scope, userAnonymizeAppliedAuditConsumer)
	if errors.Is(err, ErrUserAnonymizeSessionApplicationAbsent) {
		return AppliedUserAnonymizeAudit{}, ErrUserAnonymizeAuditApplicationAbsent
	}
	return AppliedUserAnonymizeAudit(result), err
}

const insertUserAnonymizeAuditApplicationSQL = insertAnonymizeSessionApplicationPrefix + userAnonymizeAppliedAuditConsumer + insertAnonymizeSessionApplicationSuffix
const readUserAnonymizeAuditApplicationSQL = readAnonymizeSessionApplicationPrefix + userAnonymizeAppliedAuditConsumer + readAnonymizeSessionApplicationSuffix

func validUserAnonymizeAuditApplicationAcknowledgement(ack identity.LifecycleAcknowledgementV1, scope UserAnonymizeCascadeScope, admission UserAnonymizeConsumerAdmission, contractVersion uint32) bool {
	if !matchingUserAnonymizeApplicationAcknowledgement(ack, scope, admission, contractVersion, userAnonymizeAppliedAuditConsumer) {
		return false
	}
	r := ack.Record()
	if r.CheckpointVersion != 1 || r.MutationVersion != 1 {
		return false
	}
	// Applied means go-audit erased every unheld free text about the user, or
	// counted retained pre-free-text records, in the transaction that signed
	// the acknowledgement. Not-applicable means the user had neither.
	return r.Status == identity.LifecycleAcknowledgementApplied ||
		r.Status == identity.LifecycleAcknowledgementNotApplicable
}
