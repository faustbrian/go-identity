package postgres

import (
	"context"
	"errors"
	"time"

	identity "github.com/faustbrian/go-identity"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
)

const userAnonymizeAppliedWebAuthnConsumer = "webauthn"

// ErrUserAnonymizeWebAuthnApplicationAbsent means the exact owner application is
// absent. It does not establish that native WebAuthn state has been erased.
var ErrUserAnonymizeWebAuthnApplicationAbsent = errors.New("identity/postgres: WebAuthn anonymization application absent")

// ErrUserAnonymizeWebAuthnApplicationOutcomeUnknown means the primary did not
// confirm the commit. Read Status or retry the exact original scope.
var ErrUserAnonymizeWebAuthnApplicationOutcomeUnknown = errors.New("identity/postgres: WebAuthn anonymization application outcome unknown")

// UserAnonymizeWebAuthnCompletionSource is the trusted same-primary native
// store. It must authenticate its already-durable exact completion inside the
// borrowed transaction, without closing it, erasing material or signing again.
// It must not infer completion from page exhaustion or absent current rows.
// It wraps ErrUserAnonymizeCompletionPending while nothing is recorded yet.
type UserAnonymizeWebAuthnCompletionSource interface {
	ReadUserAnonymizeWebAuthnCompletion(context.Context, pgx.Tx, UserAnonymizeCascadeScope) (identity.LifecycleAcknowledgementV1, error)
}

// UserAnonymizeWebAuthnApplicationConfig pins the original consumer and retention
// contracts to the selected native completion store.
type UserAnonymizeWebAuthnApplicationConfig struct {
	ConsumerContract       StatusConsumerContract
	RetentionPolicyVersion uint64
	MaximumDuration        time.Duration
	Completion             UserAnonymizeWebAuthnCompletionSource
}

// AppliedUserAnonymizeWebAuthn is the kernel's retained application of one original
// WebAuthn acknowledgement, not another acknowledgement or account terminal receipt.
type AppliedUserAnonymizeWebAuthn struct {
	AcknowledgementDigest [32]byte
	EvidenceKeyVersion    uint32
	AppliedAt             time.Time
}

// UserAnonymizeWebAuthnApplication settles only the native webauthn consumer.
// It borrows the configured primary and starts no background work.
type UserAnonymizeWebAuthnApplication struct {
	application *UserAnonymizeSessionApplication
}

// NewUserAnonymizeWebAuthnApplication selects a trusted completion source without
// I/O. Install UserAnonymizeConsumerOwnerMigrationSource before use.
func NewUserAnonymizeWebAuthnApplication(pool *database.Pool, config UserAnonymizeWebAuthnApplicationConfig) (*UserAnonymizeWebAuthnApplication, error) {
	if nilQueryDependency(config.Completion) {
		return nil, identity.InvalidInputError{Field: "user_anonymize_webauthn_application"}
	}
	application, err := newUserAnonymizeSessionApplication(pool, UserAnonymizeConsumerSelection{
		ID: userAnonymizeAppliedWebAuthnConsumer, Contract: config.ConsumerContract, RetentionPolicyVersion: config.RetentionPolicyVersion,
	}, config.MaximumDuration, config.Completion.ReadUserAnonymizeWebAuthnCompletion)
	if err != nil {
		return nil, identity.InvalidInputError{Field: "user_anonymize_webauthn_application"}
	}
	return &UserAnonymizeWebAuthnApplication{application: application}, nil
}

// Apply projects an authenticated already-committed WebAuthn acknowledgement under
// the original admission locks. Trusted dispatch must own the exact scope.
// A later hold does not erase the earlier committed receipt. No cleanup,
// waiver or account terminalization is performed.
func (s *UserAnonymizeWebAuthnApplication) Apply(ctx context.Context, scope UserAnonymizeCascadeScope) (AppliedUserAnonymizeWebAuthn, error) {
	if s == nil || s.application == nil || !validSessionApplicationScope(ctx, scope) {
		return AppliedUserAnonymizeWebAuthn{}, identity.InvalidInputError{Field: "user_anonymize_webauthn_application_scope"}
	}
	result, err := s.application.apply(ctx, scope, userAnonymizeAppliedWebAuthnConsumer)
	if errors.Is(err, ErrUserAnonymizeSessionApplicationOutcomeUnknown) {
		return AppliedUserAnonymizeWebAuthn{}, ErrUserAnonymizeWebAuthnApplicationOutcomeUnknown
	}
	return AppliedUserAnonymizeWebAuthn(result), err
}

// Status returns the kernel's original application without re-reading native
// completion or granting current account authority. Absence is not clearance.
func (s *UserAnonymizeWebAuthnApplication) Status(ctx context.Context, scope UserAnonymizeCascadeScope) (AppliedUserAnonymizeWebAuthn, error) {
	if s == nil || s.application == nil || !validSessionApplicationScope(ctx, scope) {
		return AppliedUserAnonymizeWebAuthn{}, identity.InvalidInputError{Field: "user_anonymize_webauthn_application_scope"}
	}
	result, err := s.application.status(ctx, scope, userAnonymizeAppliedWebAuthnConsumer)
	if errors.Is(err, ErrUserAnonymizeSessionApplicationAbsent) {
		return AppliedUserAnonymizeWebAuthn{}, ErrUserAnonymizeWebAuthnApplicationAbsent
	}
	return AppliedUserAnonymizeWebAuthn(result), err
}

const insertUserAnonymizeWebAuthnApplicationSQL = insertAnonymizeSessionApplicationPrefix + userAnonymizeAppliedWebAuthnConsumer + insertAnonymizeSessionApplicationSuffix
const readUserAnonymizeWebAuthnApplicationSQL = readAnonymizeSessionApplicationPrefix + userAnonymizeAppliedWebAuthnConsumer + readAnonymizeSessionApplicationSuffix

func validUserAnonymizeWebAuthnApplicationAcknowledgement(ack identity.LifecycleAcknowledgementV1, scope UserAnonymizeCascadeScope, admission UserAnonymizeConsumerAdmission, contractVersion uint32) bool {
	if !matchingUserAnonymizeApplicationAcknowledgement(ack, scope, admission, contractVersion, userAnonymizeAppliedWebAuthnConsumer) {
		return false
	}
	// The native checkpoint is one plus the erased row count, so proved
	// absence is always the first checkpoint. Silence is not absence.
	r := ack.Record()
	return r.CheckpointVersion > 0 && r.CheckpointVersion == r.MutationVersion &&
		(r.Status == identity.LifecycleAcknowledgementApplied || r.Status == identity.LifecycleAcknowledgementNotApplicable && r.CheckpointVersion == 1)
}
