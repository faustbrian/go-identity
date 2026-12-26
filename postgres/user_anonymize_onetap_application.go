package postgres

import (
	"context"
	"errors"
	"time"

	identity "github.com/faustbrian/go-identity"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
)

const userAnonymizeAppliedOneTapConsumer = "identity/oauth/onetap"

// ErrUserAnonymizeOneTapApplicationAbsent means the exact owner application is
// absent. It does not establish that One Tap custody has been erased.
var ErrUserAnonymizeOneTapApplicationAbsent = errors.New("identity/postgres: One Tap anonymization application absent")

// ErrUserAnonymizeOneTapApplicationOutcomeUnknown means the primary did not
// confirm the commit. Read Status or retry the exact original scope.
var ErrUserAnonymizeOneTapApplicationOutcomeUnknown = errors.New("identity/postgres: One Tap anonymization application outcome unknown")

// UserAnonymizeOneTapCompletionSource is the trusted same-primary One Tap
// store (oauth/postgres OneTapUserAnonymization). It must authenticate its
// already-durable exact acknowledgement inside the borrowed transaction,
// without closing it, erasing custody or signing again.
// It wraps ErrUserAnonymizeCompletionPending while nothing is recorded yet.
type UserAnonymizeOneTapCompletionSource interface {
	ReadUserAnonymizeOneTapCompletion(context.Context, pgx.Tx, UserAnonymizeCascadeScope) (identity.LifecycleAcknowledgementV1, error)
}

// UserAnonymizeOneTapApplicationConfig pins the original consumer and retention
// contracts to the selected native completion store.
type UserAnonymizeOneTapApplicationConfig struct {
	ConsumerContract       StatusConsumerContract
	RetentionPolicyVersion uint64
	MaximumDuration        time.Duration
	Completion             UserAnonymizeOneTapCompletionSource
}

// AppliedUserAnonymizeOneTap is the kernel's retained application of one original
// One Tap acknowledgement, not another acknowledgement or account terminal receipt.
type AppliedUserAnonymizeOneTap struct {
	AcknowledgementDigest [32]byte
	EvidenceKeyVersion    uint32
	AppliedAt             time.Time
}

// UserAnonymizeOneTapApplication settles only the identity/oauth/onetap consumer.
// It borrows the configured primary and starts no background work.
type UserAnonymizeOneTapApplication struct {
	application *UserAnonymizeSessionApplication
}

// NewUserAnonymizeOneTapApplication selects a trusted completion source without
// I/O. Install UserAnonymizeConsumerOwnerMigrationSource before activation.
func NewUserAnonymizeOneTapApplication(pool *database.Pool, config UserAnonymizeOneTapApplicationConfig) (*UserAnonymizeOneTapApplication, error) {
	if nilQueryDependency(config.Completion) {
		return nil, identity.InvalidInputError{Field: "user_anonymize_onetap_application"}
	}
	application, err := newUserAnonymizeSessionApplication(pool, UserAnonymizeConsumerSelection{
		ID: userAnonymizeAppliedOneTapConsumer, Contract: config.ConsumerContract, RetentionPolicyVersion: config.RetentionPolicyVersion,
	}, config.MaximumDuration, config.Completion.ReadUserAnonymizeOneTapCompletion)
	if err != nil {
		return nil, identity.InvalidInputError{Field: "user_anonymize_onetap_application"}
	}
	return &UserAnonymizeOneTapApplication{application: application}, nil
}

// Apply projects an authenticated already-committed One Tap acknowledgement under
// the original admission locks. Trusted dispatch must own the exact scope.
// A later hold does not erase the earlier committed receipt. No cleanup,
// One Tap or proxy settlement, waiver or account terminalization is performed.
func (s *UserAnonymizeOneTapApplication) Apply(ctx context.Context, scope UserAnonymizeCascadeScope) (AppliedUserAnonymizeOneTap, error) {
	if s == nil || s.application == nil || !validSessionApplicationScope(ctx, scope) {
		return AppliedUserAnonymizeOneTap{}, identity.InvalidInputError{Field: "user_anonymize_onetap_application_scope"}
	}
	result, err := s.application.apply(ctx, scope, userAnonymizeAppliedOneTapConsumer)
	if errors.Is(err, ErrUserAnonymizeSessionApplicationOutcomeUnknown) {
		return AppliedUserAnonymizeOneTap{}, ErrUserAnonymizeOneTapApplicationOutcomeUnknown
	}
	return AppliedUserAnonymizeOneTap(result), err
}

// Status returns the kernel's original application without re-reading native
// completion or granting current account authority. Absence is not clearance.
func (s *UserAnonymizeOneTapApplication) Status(ctx context.Context, scope UserAnonymizeCascadeScope) (AppliedUserAnonymizeOneTap, error) {
	if s == nil || s.application == nil || !validSessionApplicationScope(ctx, scope) {
		return AppliedUserAnonymizeOneTap{}, identity.InvalidInputError{Field: "user_anonymize_onetap_application_scope"}
	}
	result, err := s.application.status(ctx, scope, userAnonymizeAppliedOneTapConsumer)
	if errors.Is(err, ErrUserAnonymizeSessionApplicationAbsent) {
		return AppliedUserAnonymizeOneTap{}, ErrUserAnonymizeOneTapApplicationAbsent
	}
	return AppliedUserAnonymizeOneTap(result), err
}

const insertUserAnonymizeOneTapApplicationSQL = insertAnonymizeSessionApplicationPrefix + userAnonymizeAppliedOneTapConsumer + insertAnonymizeSessionApplicationSuffix
const readUserAnonymizeOneTapApplicationSQL = readAnonymizeSessionApplicationPrefix + userAnonymizeAppliedOneTapConsumer + readAnonymizeSessionApplicationSuffix

func validUserAnonymizeOneTapApplicationAcknowledgement(ack identity.LifecycleAcknowledgementV1, scope UserAnonymizeCascadeScope, admission UserAnonymizeConsumerAdmission, contractVersion uint32) bool {
	if !validUserAnonymizeApplicationAcknowledgement(ack, scope, admission, contractVersion, userAnonymizeAppliedOneTapConsumer) {
		return false
	}
	// The consumer records exactly one applied checkpoint; it has no
	// not-applicable variant, so nothing else proves erasure.
	r := ack.Record()
	return r.Status == identity.LifecycleAcknowledgementApplied && r.CheckpointVersion == 1 && r.MutationVersion == 1
}
