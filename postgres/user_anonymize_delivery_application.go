package postgres

import (
	"context"
	"errors"
	"time"

	identity "github.com/faustbrian/go-identity"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
)

const userAnonymizeAppliedDeliveryConsumer = "identity/delivery"

// ErrUserAnonymizeDeliveryApplicationAbsent means the exact owner application is
// absent. It does not establish that native delivery state has been erased.
var ErrUserAnonymizeDeliveryApplicationAbsent = errors.New("identity/postgres: identity/delivery anonymization application absent")

// ErrUserAnonymizeDeliveryApplicationOutcomeUnknown means the primary did not
// confirm the commit. Read Status or retry the exact original scope.
var ErrUserAnonymizeDeliveryApplicationOutcomeUnknown = errors.New("identity/postgres: identity/delivery anonymization application outcome unknown")

// UserAnonymizeDeliveryCompletionSource is the trusted same-primary native
// store. It must authenticate its already-durable exact completion inside the
// borrowed transaction, without closing it, erasing material or signing again.
// It must not infer completion from page exhaustion or absent current rows.
// It wraps ErrUserAnonymizeCompletionPending while nothing is recorded yet.
type UserAnonymizeDeliveryCompletionSource interface {
	ReadUserAnonymizeDeliveryCompletion(context.Context, pgx.Tx, UserAnonymizeCascadeScope) (identity.LifecycleAcknowledgementV1, error)
}

// UserAnonymizeDeliveryApplicationConfig pins the original consumer and retention
// contracts to the selected native completion store.
type UserAnonymizeDeliveryApplicationConfig struct {
	ConsumerContract       StatusConsumerContract
	RetentionPolicyVersion uint64
	MaximumDuration        time.Duration
	Completion             UserAnonymizeDeliveryCompletionSource
}

// AppliedUserAnonymizeDelivery is the kernel's retained application of one original
// delivery acknowledgement, not another acknowledgement or account terminal receipt.
type AppliedUserAnonymizeDelivery struct {
	AcknowledgementDigest [32]byte
	EvidenceKeyVersion    uint32
	AppliedAt             time.Time
}

// UserAnonymizeDeliveryApplication settles only the native delivery consumer.
// It borrows the configured primary and starts no background work.
type UserAnonymizeDeliveryApplication struct {
	application *UserAnonymizeSessionApplication
}

// NewUserAnonymizeDeliveryApplication selects a trusted completion source without
// I/O. Install UserAnonymizeConsumerOwnerMigrationSource before use.
func NewUserAnonymizeDeliveryApplication(pool *database.Pool, config UserAnonymizeDeliveryApplicationConfig) (*UserAnonymizeDeliveryApplication, error) {
	if nilQueryDependency(config.Completion) {
		return nil, identity.InvalidInputError{Field: "user_anonymize_delivery_application"}
	}
	application, err := newUserAnonymizeSessionApplication(pool, UserAnonymizeConsumerSelection{
		ID: userAnonymizeAppliedDeliveryConsumer, Contract: config.ConsumerContract, RetentionPolicyVersion: config.RetentionPolicyVersion,
	}, config.MaximumDuration, config.Completion.ReadUserAnonymizeDeliveryCompletion)
	if err != nil {
		return nil, identity.InvalidInputError{Field: "user_anonymize_delivery_application"}
	}
	return &UserAnonymizeDeliveryApplication{application: application}, nil
}

// Apply projects an authenticated already-committed delivery acknowledgement under
// the original admission locks. Trusted dispatch must own the exact scope.
// A later hold does not erase the earlier committed receipt. No cleanup,
// waiver or account terminalization is performed.
func (s *UserAnonymizeDeliveryApplication) Apply(ctx context.Context, scope UserAnonymizeCascadeScope) (AppliedUserAnonymizeDelivery, error) {
	if s == nil || s.application == nil || !validSessionApplicationScope(ctx, scope) {
		return AppliedUserAnonymizeDelivery{}, identity.InvalidInputError{Field: "user_anonymize_delivery_application_scope"}
	}
	result, err := s.application.apply(ctx, scope, userAnonymizeAppliedDeliveryConsumer)
	if errors.Is(err, ErrUserAnonymizeSessionApplicationOutcomeUnknown) {
		return AppliedUserAnonymizeDelivery{}, ErrUserAnonymizeDeliveryApplicationOutcomeUnknown
	}
	return AppliedUserAnonymizeDelivery(result), err
}

// Status returns the kernel's original application without re-reading native
// completion or granting current account authority. Absence is not clearance.
func (s *UserAnonymizeDeliveryApplication) Status(ctx context.Context, scope UserAnonymizeCascadeScope) (AppliedUserAnonymizeDelivery, error) {
	if s == nil || s.application == nil || !validSessionApplicationScope(ctx, scope) {
		return AppliedUserAnonymizeDelivery{}, identity.InvalidInputError{Field: "user_anonymize_delivery_application_scope"}
	}
	result, err := s.application.status(ctx, scope, userAnonymizeAppliedDeliveryConsumer)
	if errors.Is(err, ErrUserAnonymizeSessionApplicationAbsent) {
		return AppliedUserAnonymizeDelivery{}, ErrUserAnonymizeDeliveryApplicationAbsent
	}
	return AppliedUserAnonymizeDelivery(result), err
}

const insertUserAnonymizeDeliveryApplicationSQL = insertAnonymizeSessionApplicationPrefix + userAnonymizeAppliedDeliveryConsumer + insertAnonymizeSessionApplicationSuffix
const readUserAnonymizeDeliveryApplicationSQL = readAnonymizeSessionApplicationPrefix + userAnonymizeAppliedDeliveryConsumer + readAnonymizeSessionApplicationSuffix

func validUserAnonymizeDeliveryApplicationAcknowledgement(ack identity.LifecycleAcknowledgementV1, scope UserAnonymizeCascadeScope, admission UserAnonymizeConsumerAdmission, contractVersion uint32) bool {
	// The native completion records only applied, at its single checkpoint,
	// once no attributable payload holds ciphertext.
	if !validUserAnonymizeApplicationAcknowledgement(ack, scope, admission, contractVersion, userAnonymizeAppliedDeliveryConsumer) {
		return false
	}
	r := ack.Record()
	return r.CheckpointVersion == 1 && r.MutationVersion == 1
}
