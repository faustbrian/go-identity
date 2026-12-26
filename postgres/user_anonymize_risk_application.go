package postgres

import (
	"context"
	"errors"
	"time"

	identity "github.com/faustbrian/go-identity"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
)

const userAnonymizeAppliedRiskConsumer = "identity/risk"

// ErrUserAnonymizeRiskApplicationAbsent means the exact owner application is
// absent. It does not establish that risk state has been erased.
var ErrUserAnonymizeRiskApplicationAbsent = errors.New("identity/postgres: risk anonymization application absent")

// ErrUserAnonymizeRiskApplicationOutcomeUnknown means the primary did not
// confirm the commit. Read Status or retry the exact original scope.
var ErrUserAnonymizeRiskApplicationOutcomeUnknown = errors.New("identity/postgres: risk anonymization application outcome unknown")

// UserAnonymizeRiskCompletionSource is the trusted same-primary risk
// contributor. It must authenticate its already-durable exact completion
// inside the borrowed transaction, without closing it, erasing material or
// signing again. It must not infer completion from page exhaustion, absent
// current rows or elapsed time alone. It wraps ErrUserAnonymizeCompletionPending
// while nothing is recorded yet.
type UserAnonymizeRiskCompletionSource interface {
	ReadUserAnonymizeRiskCompletion(context.Context, pgx.Tx, UserAnonymizeCascadeScope) (identity.LifecycleAcknowledgementV1, error)
}

// UserAnonymizeRiskApplicationConfig pins the original consumer and retention
// contracts to the selected risk completion source.
type UserAnonymizeRiskApplicationConfig struct {
	ConsumerContract       StatusConsumerContract
	RetentionPolicyVersion uint64
	MaximumDuration        time.Duration
	Completion             UserAnonymizeRiskCompletionSource
}

// AppliedUserAnonymizeRisk is the kernel's retained application of one
// original risk acknowledgement, not another acknowledgement or an account
// terminal receipt.
type AppliedUserAnonymizeRisk struct {
	AcknowledgementDigest [32]byte
	EvidenceKeyVersion    uint32
	AppliedAt             time.Time
}

// UserAnonymizeRiskApplication settles only the identity/risk consumer. It
// borrows the configured primary and starts no background work.
type UserAnonymizeRiskApplication struct {
	application *UserAnonymizeSessionApplication
}

// NewUserAnonymizeRiskApplication selects a trusted completion source without
// I/O. Install UserAnonymizeConsumerOwnerMigrationSource before use.
func NewUserAnonymizeRiskApplication(pool *database.Pool, config UserAnonymizeRiskApplicationConfig) (*UserAnonymizeRiskApplication, error) {
	if nilQueryDependency(config.Completion) {
		return nil, identity.InvalidInputError{Field: "user_anonymize_risk_application"}
	}
	application, err := newUserAnonymizeSessionApplication(pool, UserAnonymizeConsumerSelection{
		ID: userAnonymizeAppliedRiskConsumer, Contract: config.ConsumerContract, RetentionPolicyVersion: config.RetentionPolicyVersion,
	}, config.MaximumDuration, config.Completion.ReadUserAnonymizeRiskCompletion)
	if err != nil {
		return nil, identity.InvalidInputError{Field: "user_anonymize_risk_application"}
	}
	return &UserAnonymizeRiskApplication{application: application}, nil
}

// Apply projects an authenticated already-committed risk acknowledgement under
// the original admission locks. Trusted dispatch must own the exact scope. A
// later hold does not erase the earlier committed receipt. No cleanup, waiver
// or account terminalization is performed.
func (s *UserAnonymizeRiskApplication) Apply(ctx context.Context, scope UserAnonymizeCascadeScope) (AppliedUserAnonymizeRisk, error) {
	if s == nil || s.application == nil || !validSessionApplicationScope(ctx, scope) {
		return AppliedUserAnonymizeRisk{}, identity.InvalidInputError{Field: "user_anonymize_risk_application_scope"}
	}
	result, err := s.application.apply(ctx, scope, userAnonymizeAppliedRiskConsumer)
	if errors.Is(err, ErrUserAnonymizeSessionApplicationOutcomeUnknown) {
		return AppliedUserAnonymizeRisk{}, ErrUserAnonymizeRiskApplicationOutcomeUnknown
	}
	return AppliedUserAnonymizeRisk(result), err
}

// Status returns the kernel's original application without re-reading the
// completion or granting current account authority. Absence is not clearance.
func (s *UserAnonymizeRiskApplication) Status(ctx context.Context, scope UserAnonymizeCascadeScope) (AppliedUserAnonymizeRisk, error) {
	if s == nil || s.application == nil || !validSessionApplicationScope(ctx, scope) {
		return AppliedUserAnonymizeRisk{}, identity.InvalidInputError{Field: "user_anonymize_risk_application_scope"}
	}
	result, err := s.application.status(ctx, scope, userAnonymizeAppliedRiskConsumer)
	if errors.Is(err, ErrUserAnonymizeSessionApplicationAbsent) {
		return AppliedUserAnonymizeRisk{}, ErrUserAnonymizeRiskApplicationAbsent
	}
	return AppliedUserAnonymizeRisk(result), err
}

const insertUserAnonymizeRiskApplicationSQL = insertAnonymizeSessionApplicationPrefix + userAnonymizeAppliedRiskConsumer + insertAnonymizeSessionApplicationSuffix
const readUserAnonymizeRiskApplicationSQL = readAnonymizeSessionApplicationPrefix + userAnonymizeAppliedRiskConsumer + readAnonymizeSessionApplicationSuffix

// validUserAnonymizeRiskApplicationAcknowledgement accepts the risk
// checkpoint, one plus the erased row count: applied at any checkpoint, since
// the user's rows may already have been tombstoned, and proved absence only
// at the first. Silence is not absence.
func validUserAnonymizeRiskApplicationAcknowledgement(ack identity.LifecycleAcknowledgementV1, scope UserAnonymizeCascadeScope, admission UserAnonymizeConsumerAdmission, contractVersion uint32) bool {
	if !matchingUserAnonymizeApplicationAcknowledgement(ack, scope, admission, contractVersion, userAnonymizeAppliedRiskConsumer) {
		return false
	}
	r := ack.Record()
	return r.CheckpointVersion > 0 && r.CheckpointVersion == r.MutationVersion &&
		(r.Status == identity.LifecycleAcknowledgementApplied || r.Status == identity.LifecycleAcknowledgementNotApplicable && r.CheckpointVersion == 1)
}
