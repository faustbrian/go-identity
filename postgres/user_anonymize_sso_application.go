package postgres

import (
	"context"
	"errors"
	"time"

	identity "github.com/faustbrian/go-identity"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
)

const userAnonymizeAppliedSSOConsumer = "sso"

// ErrUserAnonymizeSSOApplicationAbsent means there is no recorded owner
// application for the exact scope. It is not proof that tokens were erased.
var ErrUserAnonymizeSSOApplicationAbsent = errors.New("identity/postgres: sso anonymization application absent")

// ErrUserAnonymizeSSOApplicationOutcomeUnknown means the primary did not
// confirm the commit. Read Status or retry the exact original scope.
var ErrUserAnonymizeSSOApplicationOutcomeUnknown = errors.New("identity/postgres: sso anonymization application outcome unknown")

// UserAnonymizeSSOCompletionSource is the trusted same-primary SSO store
// (go-sso postgres SSOAnonymization). Inside the supplied transaction, which
// it does not own, it authenticates the already durable signed
// acknowledgement for the exact scope and frozen contract; it must not sign
// again, erase tokens or perform an external effect.
// It wraps ErrUserAnonymizeCompletionPending while nothing is recorded yet.
type UserAnonymizeSSOCompletionSource interface {
	ReadUserAnonymizeSSOCompletion(context.Context, pgx.Tx, UserAnonymizeCascadeScope) (identity.LifecycleAcknowledgementV1, error)
}

// UserAnonymizeSSOApplicationConfig pins the original sso contract and
// retention revision to the selected native store.
type UserAnonymizeSSOApplicationConfig struct {
	ConsumerContract       StatusConsumerContract
	RetentionPolicyVersion uint64
	MaximumDuration        time.Duration
	Completion             UserAnonymizeSSOCompletionSource
}

// AppliedUserAnonymizeSSO is the owner's record of one original sso
// acknowledgement. It is not a new acknowledgement or a terminal receipt.
type AppliedUserAnonymizeSSO struct {
	AcknowledgementDigest [32]byte
	EvidenceKeyVersion    uint32
	AppliedAt             time.Time
}

// UserAnonymizeSSOApplication records closure of the sso consumer only.
type UserAnonymizeSSOApplication struct {
	application *UserAnonymizeSessionApplication
}

// NewUserAnonymizeSSOApplication selects a trusted sso store without I/O.
// Install the owner application migrations, including the supported-owner
// widening that admits "sso", before use.
func NewUserAnonymizeSSOApplication(pool *database.Pool, config UserAnonymizeSSOApplicationConfig) (*UserAnonymizeSSOApplication, error) {
	if nilQueryDependency(config.Completion) {
		return nil, identity.InvalidInputError{Field: "user_anonymize_sso_application"}
	}
	application, err := newUserAnonymizeSessionApplication(pool, UserAnonymizeConsumerSelection{
		ID: userAnonymizeAppliedSSOConsumer, Contract: config.ConsumerContract, RetentionPolicyVersion: config.RetentionPolicyVersion,
	}, config.MaximumDuration, config.Completion.ReadUserAnonymizeSSOCompletion)
	if err != nil {
		return nil, identity.InvalidInputError{Field: "user_anonymize_sso_application"}
	}
	return &UserAnonymizeSSOApplication{application: application}, nil
}

// Apply records the original sso acknowledgement from trusted dispatch for
// this exact scope. It performs no erasure, waiver or account terminalization.
func (s *UserAnonymizeSSOApplication) Apply(ctx context.Context, scope UserAnonymizeCascadeScope) (AppliedUserAnonymizeSSO, error) {
	if s == nil || s.application == nil || !validSessionApplicationScope(ctx, scope) {
		return AppliedUserAnonymizeSSO{}, identity.InvalidInputError{Field: "user_anonymize_sso_application_scope"}
	}
	result, err := s.application.apply(ctx, scope, userAnonymizeAppliedSSOConsumer)
	if errors.Is(err, ErrUserAnonymizeSessionApplicationOutcomeUnknown) {
		return AppliedUserAnonymizeSSO{}, ErrUserAnonymizeSSOApplicationOutcomeUnknown
	}
	return AppliedUserAnonymizeSSO(result), err
}

// Status returns the owner's original application without re-reading the
// native receipt or conferring current account authority.
func (s *UserAnonymizeSSOApplication) Status(ctx context.Context, scope UserAnonymizeCascadeScope) (AppliedUserAnonymizeSSO, error) {
	if s == nil || s.application == nil || !validSessionApplicationScope(ctx, scope) {
		return AppliedUserAnonymizeSSO{}, identity.InvalidInputError{Field: "user_anonymize_sso_application_scope"}
	}
	result, err := s.application.status(ctx, scope, userAnonymizeAppliedSSOConsumer)
	if errors.Is(err, ErrUserAnonymizeSessionApplicationAbsent) {
		return AppliedUserAnonymizeSSO{}, ErrUserAnonymizeSSOApplicationAbsent
	}
	return AppliedUserAnonymizeSSO(result), err
}

const insertUserAnonymizeSSOApplicationSQL = insertAnonymizeSessionApplicationPrefix + userAnonymizeAppliedSSOConsumer + insertAnonymizeSessionApplicationSuffix
const readUserAnonymizeSSOApplicationSQL = readAnonymizeSessionApplicationPrefix + userAnonymizeAppliedSSOConsumer + readAnonymizeSessionApplicationSuffix

func validUserAnonymizeSSOApplicationAcknowledgement(ack identity.LifecycleAcknowledgementV1, scope UserAnonymizeCascadeScope, admission UserAnonymizeConsumerAdmission, contractVersion uint32) bool {
	if !matchingUserAnonymizeApplicationAcknowledgement(ack, scope, admission, contractVersion, userAnonymizeAppliedSSOConsumer) {
		return false
	}
	r := ack.Record()
	if r.CheckpointVersion != 1 || r.MutationVersion != 1 {
		return false
	}
	// Applied means go-sso erased every retained token set of the user in the
	// same transaction as its acknowledgement. Not-applicable is signed only
	// by go-sso's not_applicable consumer, which refuses while the host stores
	// SSO token custody with a retained set for the user
	// (go-sso postgres provider_token_anonymization.go ssoTokenCustodyRetained).
	return r.Status == identity.LifecycleAcknowledgementApplied ||
		r.Status == identity.LifecycleAcknowledgementNotApplicable
}
