package postgres

import (
	"context"
	"errors"
	"time"

	identity "github.com/faustbrian/go-identity"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
)

const (
	userAnonymizeAppliedOAuthServerConsumer = "oauth-server"
	userAnonymizeAppliedOIDCConsumer        = "oauth-server/oidc"
)

// ErrUserAnonymizeOAuthServerApplicationAbsent means the exact owner
// application is absent. It does not establish that OAuth server state has
// been erased.
var ErrUserAnonymizeOAuthServerApplicationAbsent = errors.New("identity/postgres: OAuth server anonymization application absent")

// ErrUserAnonymizeOAuthServerApplicationOutcomeUnknown means the primary did
// not confirm the commit. Read Status or retry the exact original scope.
var ErrUserAnonymizeOAuthServerApplicationOutcomeUnknown = errors.New("identity/postgres: OAuth server anonymization application outcome unknown")

// UserAnonymizeOAuthServerCompletionSource is the trusted same-primary OAuth
// server contributor of the selected consumer. It must authenticate its
// already-durable exact completion inside the borrowed transaction, without
// closing it, erasing material or signing again. It must not infer
// completion from page exhaustion or absent current rows. It wraps
// ErrUserAnonymizeCompletionPending while nothing is recorded yet.
type UserAnonymizeOAuthServerCompletionSource interface {
	ReadUserAnonymizeCompletion(context.Context, pgx.Tx, UserAnonymizeCascadeScope) (identity.LifecycleAcknowledgementV1, error)
}

// UserAnonymizeOAuthServerApplicationConfig pins one OAuth server consumer,
// "oauth-server" or "oauth-server/oidc", and its original consumer and
// retention contracts to the selected completion source.
type UserAnonymizeOAuthServerApplicationConfig struct {
	Consumer               string
	ConsumerContract       StatusConsumerContract
	RetentionPolicyVersion uint64
	MaximumDuration        time.Duration
	Completion             UserAnonymizeOAuthServerCompletionSource
}

// AppliedUserAnonymizeOAuthServer is the kernel's retained application of one
// original OAuth server acknowledgement, not another acknowledgement or an
// account terminal receipt.
type AppliedUserAnonymizeOAuthServer struct {
	AcknowledgementDigest [32]byte
	EvidenceKeyVersion    uint32
	AppliedAt             time.Time
}

// UserAnonymizeOAuthServerApplication settles only its selected OAuth server
// consumer. It borrows the configured primary and starts no background work.
type UserAnonymizeOAuthServerApplication struct {
	consumer    string
	application *UserAnonymizeSessionApplication
}

// NewUserAnonymizeOAuthServerApplication selects a trusted completion source
// without I/O. Install UserAnonymizeConsumerOwnerMigrationSource before use.
func NewUserAnonymizeOAuthServerApplication(pool *database.Pool, config UserAnonymizeOAuthServerApplicationConfig) (*UserAnonymizeOAuthServerApplication, error) {
	if nilQueryDependency(config.Completion) || config.Consumer != userAnonymizeAppliedOAuthServerConsumer && config.Consumer != userAnonymizeAppliedOIDCConsumer {
		return nil, identity.InvalidInputError{Field: "user_anonymize_oauth_server_application"}
	}
	application, err := newUserAnonymizeSessionApplication(pool, UserAnonymizeConsumerSelection{
		ID: config.Consumer, Contract: config.ConsumerContract, RetentionPolicyVersion: config.RetentionPolicyVersion,
	}, config.MaximumDuration, config.Completion.ReadUserAnonymizeCompletion)
	if err != nil {
		return nil, identity.InvalidInputError{Field: "user_anonymize_oauth_server_application"}
	}
	return &UserAnonymizeOAuthServerApplication{consumer: config.Consumer, application: application}, nil
}

// Apply projects an authenticated already-committed OAuth server
// acknowledgement under the original admission locks. Trusted dispatch must
// own the exact scope. A later hold does not erase the earlier committed
// receipt. No cleanup, waiver or account terminalization is performed.
func (s *UserAnonymizeOAuthServerApplication) Apply(ctx context.Context, scope UserAnonymizeCascadeScope) (AppliedUserAnonymizeOAuthServer, error) {
	if s == nil || s.application == nil || !validSessionApplicationScope(ctx, scope) {
		return AppliedUserAnonymizeOAuthServer{}, identity.InvalidInputError{Field: "user_anonymize_oauth_server_application_scope"}
	}
	result, err := s.application.apply(ctx, scope, s.consumer)
	if errors.Is(err, ErrUserAnonymizeSessionApplicationOutcomeUnknown) {
		return AppliedUserAnonymizeOAuthServer{}, ErrUserAnonymizeOAuthServerApplicationOutcomeUnknown
	}
	return AppliedUserAnonymizeOAuthServer(result), err
}

// Status returns the kernel's original application without re-reading the
// completion or granting current account authority. Absence is not clearance.
func (s *UserAnonymizeOAuthServerApplication) Status(ctx context.Context, scope UserAnonymizeCascadeScope) (AppliedUserAnonymizeOAuthServer, error) {
	if s == nil || s.application == nil || !validSessionApplicationScope(ctx, scope) {
		return AppliedUserAnonymizeOAuthServer{}, identity.InvalidInputError{Field: "user_anonymize_oauth_server_application_scope"}
	}
	result, err := s.application.status(ctx, scope, s.consumer)
	if errors.Is(err, ErrUserAnonymizeSessionApplicationAbsent) {
		return AppliedUserAnonymizeOAuthServer{}, ErrUserAnonymizeOAuthServerApplicationAbsent
	}
	return AppliedUserAnonymizeOAuthServer(result), err
}

const insertUserAnonymizeOAuthServerApplicationSQL = insertAnonymizeSessionApplicationPrefix + userAnonymizeAppliedOAuthServerConsumer + insertAnonymizeSessionApplicationSuffix
const readUserAnonymizeOAuthServerApplicationSQL = readAnonymizeSessionApplicationPrefix + userAnonymizeAppliedOAuthServerConsumer + readAnonymizeSessionApplicationSuffix
const insertUserAnonymizeOIDCApplicationSQL = insertAnonymizeSessionApplicationPrefix + userAnonymizeAppliedOIDCConsumer + insertAnonymizeSessionApplicationSuffix
const readUserAnonymizeOIDCApplicationSQL = readAnonymizeSessionApplicationPrefix + userAnonymizeAppliedOIDCConsumer + readAnonymizeSessionApplicationSuffix

// validUserAnonymizeOAuthServerApplicationAcknowledgement accepts the OAuth
// server checkpoint, one plus the erased row count: applied at any
// checkpoint, since the user's rows may already have needed no change, and
// proved absence only at the first. Silence is not absence.
func validUserAnonymizeOAuthServerApplicationAcknowledgement(ack identity.LifecycleAcknowledgementV1, scope UserAnonymizeCascadeScope, admission UserAnonymizeConsumerAdmission, contractVersion uint32, consumer string) bool {
	if !matchingUserAnonymizeApplicationAcknowledgement(ack, scope, admission, contractVersion, consumer) {
		return false
	}
	r := ack.Record()
	return r.CheckpointVersion > 0 && r.CheckpointVersion == r.MutationVersion &&
		(r.Status == identity.LifecycleAcknowledgementApplied || r.Status == identity.LifecycleAcknowledgementNotApplicable && r.CheckpointVersion == 1)
}
