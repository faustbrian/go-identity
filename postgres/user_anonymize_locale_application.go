package postgres

import (
	"context"
	"errors"
	"time"

	identity "github.com/faustbrian/go-identity"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
)

const userAnonymizeAppliedLocaleConsumer = "identity/i18n"

// ErrUserAnonymizeLocaleApplicationAbsent means there is no recorded owner
// application for the exact scope. It is not proof of absent preferences.
var ErrUserAnonymizeLocaleApplicationAbsent = errors.New("identity/postgres: locale anonymization application absent")

// ErrUserAnonymizeLocaleApplicationOutcomeUnknown means the primary did not
// confirm the commit. Read Status or retry the exact original scope.
var ErrUserAnonymizeLocaleApplicationOutcomeUnknown = errors.New("identity/postgres: locale anonymization application outcome unknown")

// UserAnonymizeLocaleCompletionSource is the trusted same-primary locale
// store. It authenticates its original durable checkpoint inside the supplied
// transaction; it must not close that transaction, erase data, or sign again.
// It wraps ErrUserAnonymizeCompletionPending while nothing is recorded yet.
type UserAnonymizeLocaleCompletionSource interface {
	ReadUserAnonymizePreferenceCompletion(context.Context, pgx.Tx, UserAnonymizeCascadeScope) (identity.LifecycleAcknowledgementV1, error)
}

// UserAnonymizeLocaleApplicationConfig pins the original locale contract and
// retention revision to the selected native store.
type UserAnonymizeLocaleApplicationConfig struct {
	ConsumerContract       StatusConsumerContract
	RetentionPolicyVersion uint64
	MaximumDuration        time.Duration
	Completion             UserAnonymizeLocaleCompletionSource
}

// AppliedUserAnonymizeLocale is the owner's record of one original locale
// acknowledgement. It is not a new acknowledgement or a terminal receipt.
type AppliedUserAnonymizeLocale struct {
	AcknowledgementDigest [32]byte
	EvidenceKeyVersion    uint32
	AppliedAt             time.Time
}

// UserAnonymizeLocaleApplication records closure of the locale consumer only.
type UserAnonymizeLocaleApplication struct {
	application *UserAnonymizeSessionApplication
}

// NewUserAnonymizeLocaleApplication selects a trusted locale store without
// I/O. Install the owner application migrations before use.
func NewUserAnonymizeLocaleApplication(pool *database.Pool, config UserAnonymizeLocaleApplicationConfig) (*UserAnonymizeLocaleApplication, error) {
	if nilQueryDependency(config.Completion) {
		return nil, identity.InvalidInputError{Field: "user_anonymize_locale_application"}
	}
	application, err := newUserAnonymizeSessionApplication(pool, UserAnonymizeConsumerSelection{
		ID: userAnonymizeAppliedLocaleConsumer, Contract: config.ConsumerContract, RetentionPolicyVersion: config.RetentionPolicyVersion,
	}, config.MaximumDuration, config.Completion.ReadUserAnonymizePreferenceCompletion)
	if err != nil {
		return nil, identity.InvalidInputError{Field: "user_anonymize_locale_application"}
	}
	return &UserAnonymizeLocaleApplication{application: application}, nil
}

// Apply records the original locale acknowledgement from trusted dispatch
// for this exact scope. A later hold does not erase the earlier committed
// receipt. Apply performs no cleanup, waiver or account terminalization.
func (s *UserAnonymizeLocaleApplication) Apply(ctx context.Context, scope UserAnonymizeCascadeScope) (AppliedUserAnonymizeLocale, error) {
	if s == nil || s.application == nil || !validSessionApplicationScope(ctx, scope) {
		return AppliedUserAnonymizeLocale{}, identity.InvalidInputError{Field: "user_anonymize_locale_application_scope"}
	}
	result, err := s.application.apply(ctx, scope, userAnonymizeAppliedLocaleConsumer)
	if errors.Is(err, ErrUserAnonymizeSessionApplicationOutcomeUnknown) {
		return AppliedUserAnonymizeLocale{}, ErrUserAnonymizeLocaleApplicationOutcomeUnknown
	}
	return AppliedUserAnonymizeLocale(result), err
}

// Status returns the owner's original application without re-reading the
// native receipt or conferring current account authority.
func (s *UserAnonymizeLocaleApplication) Status(ctx context.Context, scope UserAnonymizeCascadeScope) (AppliedUserAnonymizeLocale, error) {
	if s == nil || s.application == nil || !validSessionApplicationScope(ctx, scope) {
		return AppliedUserAnonymizeLocale{}, identity.InvalidInputError{Field: "user_anonymize_locale_application_scope"}
	}
	result, err := s.application.status(ctx, scope, userAnonymizeAppliedLocaleConsumer)
	if errors.Is(err, ErrUserAnonymizeSessionApplicationAbsent) {
		return AppliedUserAnonymizeLocale{}, ErrUserAnonymizeLocaleApplicationAbsent
	}
	return AppliedUserAnonymizeLocale(result), err
}

const insertUserAnonymizeLocaleApplicationSQL = insertAnonymizeSessionApplicationPrefix + userAnonymizeAppliedLocaleConsumer + insertAnonymizeSessionApplicationSuffix
const readUserAnonymizeLocaleApplicationSQL = readAnonymizeSessionApplicationPrefix + userAnonymizeAppliedLocaleConsumer + readAnonymizeSessionApplicationSuffix

func validUserAnonymizeLocaleApplicationAcknowledgement(ack identity.LifecycleAcknowledgementV1, scope UserAnonymizeCascadeScope, admission UserAnonymizeConsumerAdmission, contractVersion uint32) bool {
	if !matchingUserAnonymizeApplicationAcknowledgement(ack, scope, admission, contractVersion, userAnonymizeAppliedLocaleConsumer) {
		return false
	}
	r := ack.Record()
	if r.CheckpointVersion == 0 || r.CheckpointVersion != r.MutationVersion {
		return false
	}
	// The native locale checkpoint is prior + 1 and proves absence only
	// when there was no prior preference or history. Silence is not absence.
	return r.Status == identity.LifecycleAcknowledgementApplied ||
		r.Status == identity.LifecycleAcknowledgementNotApplicable && r.CheckpointVersion == 1
}
