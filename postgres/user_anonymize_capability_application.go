package postgres

import (
	"context"
	"errors"
	"time"

	identity "github.com/faustbrian/go-identity"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
)

const userAnonymizeAppliedCapabilityConsumer = "capability/postgres"

// ErrUserAnonymizeCapabilityApplicationAbsent means the exact owner application is
// absent. It does not establish that capability custody has been settled.
var ErrUserAnonymizeCapabilityApplicationAbsent = errors.New("identity/postgres: capability anonymization application absent")

// ErrUserAnonymizeCapabilityApplicationOutcomeUnknown means the primary did not
// confirm the commit. Read Status or retry the exact original scope.
var ErrUserAnonymizeCapabilityApplicationOutcomeUnknown = errors.New("identity/postgres: capability anonymization application outcome unknown")

// UserAnonymizeCapabilityCompletionSource is the trusted same-primary one-use
// capability store (go-capability postgres/identity UserAnonymizeContributor).
// It must authenticate its already-durable exact acknowledgement inside the
// borrowed transaction, without closing it, revoking or signing again.
// It wraps ErrUserAnonymizeCompletionPending while nothing is recorded yet.
type UserAnonymizeCapabilityCompletionSource interface {
	ReadUserAnonymizeCapabilityCompletion(context.Context, pgx.Tx, UserAnonymizeCascadeScope) (identity.LifecycleAcknowledgementV1, error)
}

// UserAnonymizeCapabilityApplicationConfig pins the original consumer and retention
// contracts to the selected native completion store.
type UserAnonymizeCapabilityApplicationConfig struct {
	ConsumerContract       StatusConsumerContract
	RetentionPolicyVersion uint64
	MaximumDuration        time.Duration
	Completion             UserAnonymizeCapabilityCompletionSource
}

// AppliedUserAnonymizeCapability is the kernel's retained application of one original
// capability acknowledgement, not another acknowledgement or account terminal receipt.
type AppliedUserAnonymizeCapability struct {
	AcknowledgementDigest [32]byte
	EvidenceKeyVersion    uint32
	AppliedAt             time.Time
}

// UserAnonymizeCapabilityApplication settles only the capability/postgres consumer.
// It borrows the configured primary and starts no background work.
type UserAnonymizeCapabilityApplication struct {
	application *UserAnonymizeSessionApplication
}

// NewUserAnonymizeCapabilityApplication selects a trusted completion source without
// I/O. Install UserAnonymizeConsumerOwnerMigrationSource before activation.
func NewUserAnonymizeCapabilityApplication(pool *database.Pool, config UserAnonymizeCapabilityApplicationConfig) (*UserAnonymizeCapabilityApplication, error) {
	if nilQueryDependency(config.Completion) {
		return nil, identity.InvalidInputError{Field: "user_anonymize_capability_application"}
	}
	application, err := newUserAnonymizeSessionApplication(pool, UserAnonymizeConsumerSelection{
		ID: userAnonymizeAppliedCapabilityConsumer, Contract: config.ConsumerContract, RetentionPolicyVersion: config.RetentionPolicyVersion,
	}, config.MaximumDuration, config.Completion.ReadUserAnonymizeCapabilityCompletion)
	if err != nil {
		return nil, identity.InvalidInputError{Field: "user_anonymize_capability_application"}
	}
	return &UserAnonymizeCapabilityApplication{application: application}, nil
}

// Apply projects an authenticated already-committed capability acknowledgement under
// the original admission locks. Trusted dispatch must own the exact scope.
// A later hold does not erase the earlier committed receipt. No revocation,
// waiver or account terminalization is performed.
func (s *UserAnonymizeCapabilityApplication) Apply(ctx context.Context, scope UserAnonymizeCascadeScope) (AppliedUserAnonymizeCapability, error) {
	if s == nil || s.application == nil || !validSessionApplicationScope(ctx, scope) {
		return AppliedUserAnonymizeCapability{}, identity.InvalidInputError{Field: "user_anonymize_capability_application_scope"}
	}
	result, err := s.application.apply(ctx, scope, userAnonymizeAppliedCapabilityConsumer)
	if errors.Is(err, ErrUserAnonymizeSessionApplicationOutcomeUnknown) {
		return AppliedUserAnonymizeCapability{}, ErrUserAnonymizeCapabilityApplicationOutcomeUnknown
	}
	return AppliedUserAnonymizeCapability(result), err
}

// Status returns the kernel's original application without re-reading native
// completion or granting current account authority. Absence is not clearance.
func (s *UserAnonymizeCapabilityApplication) Status(ctx context.Context, scope UserAnonymizeCascadeScope) (AppliedUserAnonymizeCapability, error) {
	if s == nil || s.application == nil || !validSessionApplicationScope(ctx, scope) {
		return AppliedUserAnonymizeCapability{}, identity.InvalidInputError{Field: "user_anonymize_capability_application_scope"}
	}
	result, err := s.application.status(ctx, scope, userAnonymizeAppliedCapabilityConsumer)
	if errors.Is(err, ErrUserAnonymizeSessionApplicationAbsent) {
		return AppliedUserAnonymizeCapability{}, ErrUserAnonymizeCapabilityApplicationAbsent
	}
	return AppliedUserAnonymizeCapability(result), err
}

const insertUserAnonymizeCapabilityApplicationSQL = insertAnonymizeSessionApplicationPrefix + userAnonymizeAppliedCapabilityConsumer + insertAnonymizeSessionApplicationSuffix
const readUserAnonymizeCapabilityApplicationSQL = readAnonymizeSessionApplicationPrefix + userAnonymizeAppliedCapabilityConsumer + readAnonymizeSessionApplicationSuffix

func validUserAnonymizeCapabilityApplicationAcknowledgement(ack identity.LifecycleAcknowledgementV1, scope UserAnonymizeCascadeScope, admission UserAnonymizeConsumerAdmission, contractVersion uint32) bool {
	if !matchingUserAnonymizeApplicationAcknowledgement(ack, scope, admission, contractVersion, userAnonymizeAppliedCapabilityConsumer) {
		return false
	}
	// The native checkpoint is one plus the revoked grant count, so a user
	// without usable grants is always the first checkpoint, and applied
	// always revoked at least one.
	r := ack.Record()
	return r.CheckpointVersion > 0 && r.CheckpointVersion == r.MutationVersion &&
		(r.Status == identity.LifecycleAcknowledgementApplied && r.CheckpointVersion > 1 ||
			r.Status == identity.LifecycleAcknowledgementNotApplicable && r.CheckpointVersion == 1)
}
