package postgres

import (
	"context"
	"errors"
	"time"

	identity "github.com/faustbrian/go-identity"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
)

const userAnonymizeAppliedOAuthProxyConsumer = "identity/oauth/proxy"

// ErrUserAnonymizeOAuthProxyApplicationAbsent means the exact owner application is
// absent. It does not establish that OAuth proxy custody has been settled.
var ErrUserAnonymizeOAuthProxyApplicationAbsent = errors.New("identity/postgres: OAuth proxy anonymization application absent")

// ErrUserAnonymizeOAuthProxyApplicationOutcomeUnknown means the primary did not
// confirm the commit. Read Status or retry the exact original scope.
var ErrUserAnonymizeOAuthProxyApplicationOutcomeUnknown = errors.New("identity/postgres: OAuth proxy anonymization application outcome unknown")

// UserAnonymizeOAuthProxyCompletionSource is the trusted same-primary OAuth
// proxy preview store (oauth/postgres ProxyPreviewAnonymization in the
// preview deployment). It must authenticate its already-durable exact
// acknowledgement inside the borrowed transaction, without closing it,
// changing custody or signing again.
// It wraps ErrUserAnonymizeCompletionPending while nothing is recorded yet.
type UserAnonymizeOAuthProxyCompletionSource interface {
	ReadUserAnonymizeOAuthProxyCompletion(context.Context, pgx.Tx, UserAnonymizeCascadeScope) (identity.LifecycleAcknowledgementV1, error)
}

// UserAnonymizeOAuthProxyApplicationConfig pins the original consumer and retention
// contracts to the selected native completion store.
type UserAnonymizeOAuthProxyApplicationConfig struct {
	ConsumerContract       StatusConsumerContract
	RetentionPolicyVersion uint64
	MaximumDuration        time.Duration
	Completion             UserAnonymizeOAuthProxyCompletionSource
}

// AppliedUserAnonymizeOAuthProxy is the kernel's retained application of one original
// OAuth proxy acknowledgement, not another acknowledgement or account terminal receipt.
type AppliedUserAnonymizeOAuthProxy struct {
	AcknowledgementDigest [32]byte
	EvidenceKeyVersion    uint32
	AppliedAt             time.Time
}

// UserAnonymizeOAuthProxyApplication settles only the identity/oauth/proxy consumer.
// It borrows the configured primary and starts no background work.
type UserAnonymizeOAuthProxyApplication struct {
	application *UserAnonymizeSessionApplication
}

// NewUserAnonymizeOAuthProxyApplication selects a trusted completion source without
// I/O. Install UserAnonymizeConsumerOwnerMigrationSource before activation.
func NewUserAnonymizeOAuthProxyApplication(pool *database.Pool, config UserAnonymizeOAuthProxyApplicationConfig) (*UserAnonymizeOAuthProxyApplication, error) {
	if nilQueryDependency(config.Completion) {
		return nil, identity.InvalidInputError{Field: "user_anonymize_oauth_proxy_application"}
	}
	application, err := newUserAnonymizeSessionApplication(pool, UserAnonymizeConsumerSelection{
		ID: userAnonymizeAppliedOAuthProxyConsumer, Contract: config.ConsumerContract, RetentionPolicyVersion: config.RetentionPolicyVersion,
	}, config.MaximumDuration, config.Completion.ReadUserAnonymizeOAuthProxyCompletion)
	if err != nil {
		return nil, identity.InvalidInputError{Field: "user_anonymize_oauth_proxy_application"}
	}
	return &UserAnonymizeOAuthProxyApplication{application: application}, nil
}

// Apply projects an authenticated already-committed OAuth proxy acknowledgement under
// the original admission locks. Trusted dispatch must own the exact scope.
// A later hold does not erase the earlier committed receipt. No cleanup,
// identity/oauth or One Tap settlement, waiver or account terminalization is performed.
func (s *UserAnonymizeOAuthProxyApplication) Apply(ctx context.Context, scope UserAnonymizeCascadeScope) (AppliedUserAnonymizeOAuthProxy, error) {
	if s == nil || s.application == nil || !validSessionApplicationScope(ctx, scope) {
		return AppliedUserAnonymizeOAuthProxy{}, identity.InvalidInputError{Field: "user_anonymize_oauth_proxy_application_scope"}
	}
	result, err := s.application.apply(ctx, scope, userAnonymizeAppliedOAuthProxyConsumer)
	if errors.Is(err, ErrUserAnonymizeSessionApplicationOutcomeUnknown) {
		return AppliedUserAnonymizeOAuthProxy{}, ErrUserAnonymizeOAuthProxyApplicationOutcomeUnknown
	}
	return AppliedUserAnonymizeOAuthProxy(result), err
}

// Status returns the kernel's original application without re-reading native
// completion or granting current account authority. Absence is not clearance.
func (s *UserAnonymizeOAuthProxyApplication) Status(ctx context.Context, scope UserAnonymizeCascadeScope) (AppliedUserAnonymizeOAuthProxy, error) {
	if s == nil || s.application == nil || !validSessionApplicationScope(ctx, scope) {
		return AppliedUserAnonymizeOAuthProxy{}, identity.InvalidInputError{Field: "user_anonymize_oauth_proxy_application_scope"}
	}
	result, err := s.application.status(ctx, scope, userAnonymizeAppliedOAuthProxyConsumer)
	if errors.Is(err, ErrUserAnonymizeSessionApplicationAbsent) {
		return AppliedUserAnonymizeOAuthProxy{}, ErrUserAnonymizeOAuthProxyApplicationAbsent
	}
	return AppliedUserAnonymizeOAuthProxy(result), err
}

const insertUserAnonymizeOAuthProxyApplicationSQL = insertAnonymizeSessionApplicationPrefix + userAnonymizeAppliedOAuthProxyConsumer + insertAnonymizeSessionApplicationSuffix
const readUserAnonymizeOAuthProxyApplicationSQL = readAnonymizeSessionApplicationPrefix + userAnonymizeAppliedOAuthProxyConsumer + readAnonymizeSessionApplicationSuffix

func validUserAnonymizeOAuthProxyApplicationAcknowledgement(ack identity.LifecycleAcknowledgementV1, scope UserAnonymizeCascadeScope, admission UserAnonymizeConsumerAdmission, contractVersion uint32) bool {
	if !matchingUserAnonymizeApplicationAcknowledgement(ack, scope, admission, contractVersion, userAnonymizeAppliedOAuthProxyConsumer) {
		return false
	}
	// The consumer records exactly one checkpoint: applied where the preview
	// retains account associations, not-applicable where it keeps no
	// user-keyed state.
	r := ack.Record()
	return (r.Status == identity.LifecycleAcknowledgementApplied || r.Status == identity.LifecycleAcknowledgementNotApplicable) &&
		r.CheckpointVersion == 1 && r.MutationVersion == 1
}
