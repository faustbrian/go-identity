package postgres

import (
	"context"
	"errors"
	"time"

	identity "github.com/faustbrian/go-identity"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
)

const userAnonymizeAppliedPasskeyConsumer = "passkey"

// ErrUserAnonymizePasskeyApplicationAbsent means the exact owner application is
// absent. It does not establish that native passkey state has been erased.
var ErrUserAnonymizePasskeyApplicationAbsent = errors.New("identity/postgres: passkey anonymization application absent")

// ErrUserAnonymizePasskeyApplicationOutcomeUnknown means the primary did not
// confirm the commit. Read Status or retry the exact original scope.
var ErrUserAnonymizePasskeyApplicationOutcomeUnknown = errors.New("identity/postgres: passkey anonymization application outcome unknown")

// UserAnonymizePasskeyCompletionSource is the trusted same-primary native
// store. It must authenticate its already-durable exact completion inside the
// borrowed transaction, without closing it, erasing material or signing again.
// It must not infer completion from page exhaustion or absent current rows.
// It wraps ErrUserAnonymizeCompletionPending while nothing is recorded yet.
type UserAnonymizePasskeyCompletionSource interface {
	ReadUserAnonymizePasskeyCompletion(context.Context, pgx.Tx, UserAnonymizeCascadeScope) (identity.LifecycleAcknowledgementV1, error)
}

// UserAnonymizePasskeyApplicationConfig pins the original consumer and retention
// contracts to the selected native completion store.
type UserAnonymizePasskeyApplicationConfig struct {
	ConsumerContract       StatusConsumerContract
	RetentionPolicyVersion uint64
	MaximumDuration        time.Duration
	Completion             UserAnonymizePasskeyCompletionSource
}

// AppliedUserAnonymizePasskey is the kernel's retained application of one original
// passkey acknowledgement, not another acknowledgement or account terminal receipt.
type AppliedUserAnonymizePasskey struct {
	AcknowledgementDigest [32]byte
	EvidenceKeyVersion    uint32
	AppliedAt             time.Time
}

// UserAnonymizePasskeyApplication settles only the native passkey consumer.
// It borrows the configured primary and starts no background work.
type UserAnonymizePasskeyApplication struct {
	application *UserAnonymizeSessionApplication
}

// NewUserAnonymizePasskeyApplication selects a trusted completion source without
// I/O. Install UserAnonymizeConsumerOwnerMigrationSource before use.
func NewUserAnonymizePasskeyApplication(pool *database.Pool, config UserAnonymizePasskeyApplicationConfig) (*UserAnonymizePasskeyApplication, error) {
	if nilQueryDependency(config.Completion) {
		return nil, identity.InvalidInputError{Field: "user_anonymize_passkey_application"}
	}
	application, err := newUserAnonymizeSessionApplication(pool, UserAnonymizeConsumerSelection{
		ID: userAnonymizeAppliedPasskeyConsumer, Contract: config.ConsumerContract, RetentionPolicyVersion: config.RetentionPolicyVersion,
	}, config.MaximumDuration, config.Completion.ReadUserAnonymizePasskeyCompletion)
	if err != nil {
		return nil, identity.InvalidInputError{Field: "user_anonymize_passkey_application"}
	}
	return &UserAnonymizePasskeyApplication{application: application}, nil
}

// Apply projects an authenticated already-committed passkey acknowledgement under
// the original admission locks. Trusted dispatch must own the exact scope.
// A later hold does not erase the earlier committed receipt. No cleanup,
// waiver or account terminalization is performed.
func (s *UserAnonymizePasskeyApplication) Apply(ctx context.Context, scope UserAnonymizeCascadeScope) (AppliedUserAnonymizePasskey, error) {
	if s == nil || s.application == nil || !validSessionApplicationScope(ctx, scope) {
		return AppliedUserAnonymizePasskey{}, identity.InvalidInputError{Field: "user_anonymize_passkey_application_scope"}
	}
	result, err := s.application.apply(ctx, scope, userAnonymizeAppliedPasskeyConsumer)
	if errors.Is(err, ErrUserAnonymizeSessionApplicationOutcomeUnknown) {
		return AppliedUserAnonymizePasskey{}, ErrUserAnonymizePasskeyApplicationOutcomeUnknown
	}
	return AppliedUserAnonymizePasskey(result), err
}

// Status returns the kernel's original application without re-reading native
// completion or granting current account authority. Absence is not clearance.
func (s *UserAnonymizePasskeyApplication) Status(ctx context.Context, scope UserAnonymizeCascadeScope) (AppliedUserAnonymizePasskey, error) {
	if s == nil || s.application == nil || !validSessionApplicationScope(ctx, scope) {
		return AppliedUserAnonymizePasskey{}, identity.InvalidInputError{Field: "user_anonymize_passkey_application_scope"}
	}
	result, err := s.application.status(ctx, scope, userAnonymizeAppliedPasskeyConsumer)
	if errors.Is(err, ErrUserAnonymizeSessionApplicationAbsent) {
		return AppliedUserAnonymizePasskey{}, ErrUserAnonymizePasskeyApplicationAbsent
	}
	return AppliedUserAnonymizePasskey(result), err
}

const insertUserAnonymizePasskeyApplicationSQL = insertAnonymizeSessionApplicationPrefix + userAnonymizeAppliedPasskeyConsumer + insertAnonymizeSessionApplicationSuffix
const readUserAnonymizePasskeyApplicationSQL = readAnonymizeSessionApplicationPrefix + userAnonymizeAppliedPasskeyConsumer + readAnonymizeSessionApplicationSuffix

func validUserAnonymizePasskeyApplicationAcknowledgement(ack identity.LifecycleAcknowledgementV1, scope UserAnonymizeCascadeScope, admission UserAnonymizeConsumerAdmission, contractVersion uint32) bool {
	if !matchingUserAnonymizeApplicationAcknowledgement(ack, scope, admission, contractVersion, userAnonymizeAppliedPasskeyConsumer) {
		return false
	}
	// The native checkpoint is one plus the erased row count, so proved
	// absence is always the first checkpoint. Silence is not absence.
	r := ack.Record()
	return r.CheckpointVersion > 0 && r.CheckpointVersion == r.MutationVersion &&
		(r.Status == identity.LifecycleAcknowledgementApplied || r.Status == identity.LifecycleAcknowledgementNotApplicable && r.CheckpointVersion == 1)
}
