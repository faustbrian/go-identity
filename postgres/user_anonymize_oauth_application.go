package postgres

import (
	"context"
	"errors"
	"time"

	identity "github.com/faustbrian/go-identity"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
)

const userAnonymizeAppliedOAuthConsumer = "identity/oauth"

// ErrUserAnonymizeOAuthApplicationAbsent means the exact owner application is
// absent. It does not establish that OAuth custody has been erased.
var ErrUserAnonymizeOAuthApplicationAbsent = errors.New("identity/postgres: OAuth anonymization application absent")

// ErrUserAnonymizeOAuthApplicationOutcomeUnknown means the primary did not
// confirm the commit. Read Status or retry the exact original scope.
var ErrUserAnonymizeOAuthApplicationOutcomeUnknown = errors.New("identity/postgres: OAuth anonymization application outcome unknown")

// UserAnonymizeOAuthCompletionSource is the trusted same-primary OAuth RP
// store (oauth/postgres UserAnonymization). It must authenticate its
// already-durable exact acknowledgement inside the borrowed transaction,
// without closing it, erasing custody or signing again.
// It wraps ErrUserAnonymizeCompletionPending while nothing is recorded yet.
type UserAnonymizeOAuthCompletionSource interface {
	ReadUserAnonymizeOAuthCompletion(context.Context, pgx.Tx, UserAnonymizeCascadeScope) (identity.LifecycleAcknowledgementV1, error)
}

// UserAnonymizeOAuthApplicationConfig pins the original consumer and retention
// contracts to the selected native completion store.
type UserAnonymizeOAuthApplicationConfig struct {
	ConsumerContract       StatusConsumerContract
	RetentionPolicyVersion uint64
	MaximumDuration        time.Duration
	Completion             UserAnonymizeOAuthCompletionSource
}

// AppliedUserAnonymizeOAuth is the kernel's retained application of one original
// OAuth acknowledgement, not another acknowledgement or account terminal receipt.
type AppliedUserAnonymizeOAuth struct {
	AcknowledgementDigest [32]byte
	EvidenceKeyVersion    uint32
	AppliedAt             time.Time
}

// UserAnonymizeOAuthApplication settles only the identity/oauth consumer.
// It borrows the configured primary and starts no background work.
type UserAnonymizeOAuthApplication struct {
	application *UserAnonymizeSessionApplication
}

// NewUserAnonymizeOAuthApplication selects a trusted completion source without
// I/O. Install UserAnonymizeConsumerOwnerMigrationSource before activation.
func NewUserAnonymizeOAuthApplication(pool *database.Pool, config UserAnonymizeOAuthApplicationConfig) (*UserAnonymizeOAuthApplication, error) {
	if nilQueryDependency(config.Completion) {
		return nil, identity.InvalidInputError{Field: "user_anonymize_oauth_application"}
	}
	application, err := newUserAnonymizeSessionApplication(pool, UserAnonymizeConsumerSelection{
		ID: userAnonymizeAppliedOAuthConsumer, Contract: config.ConsumerContract, RetentionPolicyVersion: config.RetentionPolicyVersion,
	}, config.MaximumDuration, config.Completion.ReadUserAnonymizeOAuthCompletion)
	if err != nil {
		return nil, identity.InvalidInputError{Field: "user_anonymize_oauth_application"}
	}
	return &UserAnonymizeOAuthApplication{application: application}, nil
}

// Apply projects an authenticated already-committed OAuth acknowledgement under
// the original admission locks. Trusted dispatch must own the exact scope.
// A later hold does not erase the earlier committed receipt. No cleanup,
// One Tap or proxy settlement, waiver or account terminalization is performed.
func (s *UserAnonymizeOAuthApplication) Apply(ctx context.Context, scope UserAnonymizeCascadeScope) (AppliedUserAnonymizeOAuth, error) {
	if s == nil || s.application == nil || !validSessionApplicationScope(ctx, scope) {
		return AppliedUserAnonymizeOAuth{}, identity.InvalidInputError{Field: "user_anonymize_oauth_application_scope"}
	}
	result, err := s.application.apply(ctx, scope, userAnonymizeAppliedOAuthConsumer)
	if errors.Is(err, ErrUserAnonymizeSessionApplicationOutcomeUnknown) {
		return AppliedUserAnonymizeOAuth{}, ErrUserAnonymizeOAuthApplicationOutcomeUnknown
	}
	return AppliedUserAnonymizeOAuth(result), err
}

// Status returns the kernel's original application without re-reading native
// completion or granting current account authority. Absence is not clearance.
func (s *UserAnonymizeOAuthApplication) Status(ctx context.Context, scope UserAnonymizeCascadeScope) (AppliedUserAnonymizeOAuth, error) {
	if s == nil || s.application == nil || !validSessionApplicationScope(ctx, scope) {
		return AppliedUserAnonymizeOAuth{}, identity.InvalidInputError{Field: "user_anonymize_oauth_application_scope"}
	}
	result, err := s.application.status(ctx, scope, userAnonymizeAppliedOAuthConsumer)
	if errors.Is(err, ErrUserAnonymizeSessionApplicationAbsent) {
		return AppliedUserAnonymizeOAuth{}, ErrUserAnonymizeOAuthApplicationAbsent
	}
	return AppliedUserAnonymizeOAuth(result), err
}

const insertUserAnonymizeOAuthApplicationSQL = insertAnonymizeSessionApplicationPrefix + userAnonymizeAppliedOAuthConsumer + insertAnonymizeSessionApplicationSuffix
const readUserAnonymizeOAuthApplicationSQL = readAnonymizeSessionApplicationPrefix + userAnonymizeAppliedOAuthConsumer + readAnonymizeSessionApplicationSuffix

func validUserAnonymizeOAuthApplicationAcknowledgement(ack identity.LifecycleAcknowledgementV1, scope UserAnonymizeCascadeScope, admission UserAnonymizeConsumerAdmission, contractVersion uint32) bool {
	if !validUserAnonymizeApplicationAcknowledgement(ack, scope, admission, contractVersion, userAnonymizeAppliedOAuthConsumer) {
		return false
	}
	// The consumer records exactly one applied checkpoint; it has no
	// not-applicable variant, so nothing else proves erasure.
	r := ack.Record()
	return r.Status == identity.LifecycleAcknowledgementApplied && r.CheckpointVersion == 1 && r.MutationVersion == 1
}
