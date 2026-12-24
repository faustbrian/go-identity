package postgres

import (
	"context"
	"errors"
	"time"

	identity "github.com/faustbrian/go-identity"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
)

const userAnonymizeAppliedMFAConsumer = "identity/mfa"

// ErrUserAnonymizeMFAApplicationAbsent means the exact owner application is
// absent. It does not establish that native MFA material has been erased.
var ErrUserAnonymizeMFAApplicationAbsent = errors.New("identity/postgres: MFA anonymization application absent")

// ErrUserAnonymizeMFAApplicationOutcomeUnknown means the primary did not
// confirm the commit. Read Status or retry the exact original scope.
var ErrUserAnonymizeMFAApplicationOutcomeUnknown = errors.New("identity/postgres: MFA anonymization application outcome unknown")

// UserAnonymizeMFACompletionSource is the trusted same-primary native MFA
// store. It must authenticate its already-durable exact completion inside the
// borrowed transaction, without closing it, erasing material or signing again.
// It must not infer completion from page exhaustion or absent current factors.
// It wraps ErrUserAnonymizeCompletionPending while nothing is recorded yet.
type UserAnonymizeMFACompletionSource interface {
	ReadUserAnonymizeMFACompletion(context.Context, pgx.Tx, UserAnonymizeCascadeScope) (identity.LifecycleAcknowledgementV1, error)
}

// UserAnonymizeMFAApplicationConfig pins the original consumer and retention
// contracts to the selected native completion store.
type UserAnonymizeMFAApplicationConfig struct {
	ConsumerContract       StatusConsumerContract
	RetentionPolicyVersion uint64
	MaximumDuration        time.Duration
	Completion             UserAnonymizeMFACompletionSource
}

// AppliedUserAnonymizeMFA is the kernel's retained application of one original
// MFA acknowledgement, not another acknowledgement or account terminal receipt.
type AppliedUserAnonymizeMFA struct {
	AcknowledgementDigest [32]byte
	EvidenceKeyVersion    uint32
	AppliedAt             time.Time
}

// UserAnonymizeMFAApplication settles only the native identity/mfa consumer.
// It borrows the configured primary and starts no background work.
type UserAnonymizeMFAApplication struct {
	application *UserAnonymizeSessionApplication
}

// NewUserAnonymizeMFAApplication selects a trusted completion source without
// I/O. Install both MFA application migration phases before activation.
func NewUserAnonymizeMFAApplication(pool *database.Pool, config UserAnonymizeMFAApplicationConfig) (*UserAnonymizeMFAApplication, error) {
	if nilQueryDependency(config.Completion) {
		return nil, identity.InvalidInputError{Field: "user_anonymize_mfa_application"}
	}
	application, err := newUserAnonymizeSessionApplication(pool, UserAnonymizeConsumerSelection{
		ID: userAnonymizeAppliedMFAConsumer, Contract: config.ConsumerContract, RetentionPolicyVersion: config.RetentionPolicyVersion,
	}, config.MaximumDuration, config.Completion.ReadUserAnonymizeMFACompletion)
	if err != nil {
		return nil, identity.InvalidInputError{Field: "user_anonymize_mfa_application"}
	}
	return &UserAnonymizeMFAApplication{application: application}, nil
}

// Apply projects an authenticated already-committed MFA acknowledgement under
// the original admission locks. Trusted dispatch must own the exact scope.
// A later hold does not erase the earlier committed receipt. No cleanup,
// WebAuthn/Passkey settlement, waiver or account terminalization is performed.
func (s *UserAnonymizeMFAApplication) Apply(ctx context.Context, scope UserAnonymizeCascadeScope) (AppliedUserAnonymizeMFA, error) {
	if s == nil || s.application == nil || !validSessionApplicationScope(ctx, scope) {
		return AppliedUserAnonymizeMFA{}, identity.InvalidInputError{Field: "user_anonymize_mfa_application_scope"}
	}
	result, err := s.application.apply(ctx, scope, userAnonymizeAppliedMFAConsumer)
	if errors.Is(err, ErrUserAnonymizeSessionApplicationOutcomeUnknown) {
		return AppliedUserAnonymizeMFA{}, ErrUserAnonymizeMFAApplicationOutcomeUnknown
	}
	return AppliedUserAnonymizeMFA(result), err
}

// Status returns the kernel's original application without re-reading native
// completion or granting current account authority. Absence is not clearance.
func (s *UserAnonymizeMFAApplication) Status(ctx context.Context, scope UserAnonymizeCascadeScope) (AppliedUserAnonymizeMFA, error) {
	if s == nil || s.application == nil || !validSessionApplicationScope(ctx, scope) {
		return AppliedUserAnonymizeMFA{}, identity.InvalidInputError{Field: "user_anonymize_mfa_application_scope"}
	}
	result, err := s.application.status(ctx, scope, userAnonymizeAppliedMFAConsumer)
	if errors.Is(err, ErrUserAnonymizeSessionApplicationAbsent) {
		return AppliedUserAnonymizeMFA{}, ErrUserAnonymizeMFAApplicationAbsent
	}
	return AppliedUserAnonymizeMFA(result), err
}

const insertUserAnonymizeMFAApplicationSQL = insertAnonymizeSessionApplicationPrefix + userAnonymizeAppliedMFAConsumer + insertAnonymizeSessionApplicationSuffix
const readUserAnonymizeMFAApplicationSQL = readAnonymizeSessionApplicationPrefix + userAnonymizeAppliedMFAConsumer + readAnonymizeSessionApplicationSuffix

func validUserAnonymizeMFAApplicationAcknowledgement(ack identity.LifecycleAcknowledgementV1, scope UserAnonymizeCascadeScope, admission UserAnonymizeConsumerAdmission, contractVersion uint32) bool {
	if !validUserAnonymizeApplicationAcknowledgement(ack, scope, admission, contractVersion, userAnonymizeAppliedMFAConsumer) {
		return false
	}
	r := ack.Record()
	return r.CheckpointVersion > 0 && r.CheckpointVersion == r.MutationVersion
}
