package mfapostgres

import (
	"context"
	"errors"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/jackc/pgx/v5"
)

// UserAnonymizeOTPConsumerOperations returns the OTP enrollment
// confirmation, the consuming operation this service owns.
func (s *OTPEnrollmentConfirmationService) UserAnonymizeOTPConsumerOperations() []identity.FeatureOperation {
	if s == nil || s.state == nil {
		return nil
	}
	return []identity.FeatureOperation{otpConfirmationOperation()}
}

// RecoverUserAnonymizeOTPConsumer settles a pending OTP enrollment
// confirmation for the trusted anonymization worker. The confirmation
// coordinator already recovers from durable state alone, as RecoverOtpVerify
// does, so it needs no original session, CSRF, primary proof or code; the
// kernel only rolls the command back or replays its stored terminal.
func (s *OTPEnrollmentConfirmationService) RecoverUserAnonymizeOTPConsumer(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope, original identity.CommandID, selection kernel.UserAnonymizeConsumerSelection, owner kernel.UserAnonymizeOTPConsumerOwner) (kernel.UserAnonymizeOTPConsumerRecoveryResult, error) {
	if s.UserAnonymizeOTPConsumerOperations() == nil {
		return kernel.UserAnonymizeOTPConsumerRecoveryResult{}, invalidEnrollment()
	}
	p := &totpURIPhase{state: s.state.shared, otpConfirmation: s.state}
	coordinator, _, err := s.state.shared.enrollment.coordinator(p)
	if err != nil {
		return kernel.UserAnonymizeOTPConsumerRecoveryResult{}, err
	}
	return coordinator.RecoverUserAnonymizeOTPConsumer(ctx, tx, scope, original, selection, owner)
}

// UserAnonymizeOTPConsumerOperations returns the active OTP step-up
// verification, the consuming operation this service owns.
func (s *OTPActiveStepUpService) UserAnonymizeOTPConsumerOperations() []identity.FeatureOperation {
	if s == nil || s.state == nil {
		return nil
	}
	return []identity.FeatureOperation{otpActiveOperation(true)}
}

// RecoverUserAnonymizeOTPConsumer settles a pending active OTP step-up
// verification for the trusted anonymization worker, through the same
// request-free coordinator RecoverOtpVerify uses.
func (s *OTPActiveStepUpService) RecoverUserAnonymizeOTPConsumer(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope, original identity.CommandID, selection kernel.UserAnonymizeConsumerSelection, owner kernel.UserAnonymizeOTPConsumerOwner) (kernel.UserAnonymizeOTPConsumerRecoveryResult, error) {
	if s.UserAnonymizeOTPConsumerOperations() == nil {
		return kernel.UserAnonymizeOTPConsumerRecoveryResult{}, invalidAuthority()
	}
	p := &otpActivePhase{state: s.state, verify: true}
	coordinator, _, err := s.state.shared.coordinator(p)
	if err != nil {
		return kernel.UserAnonymizeOTPConsumerRecoveryResult{}, err
	}
	return coordinator.RecoverUserAnonymizeOTPConsumer(ctx, tx, scope, original, selection, owner)
}

// OTPConfirmationConsumerRecoverer is the anonymization recoverer for the
// OTP confirmation operation, which an enrollment confirmation and a factor
// replacement confirmation share exactly. It routes each pending command by
// the factor its binding names: a factor that replaces another goes to the
// replacement confirmation, one that replaces none to the enrollment
// confirmation, and a binding naming no factor is refused, never defaulted.
type OTPConfirmationConsumerRecoverer struct {
	enrollment, replacement *OTPEnrollmentConfirmationService
}

// NewOTPConfirmationConsumerRecoverer composes the confirmation route's
// recoverer. replacement is nil when factor replacement is not composed;
// a pending confirmation of a replacement factor, left from a graph that
// once composed it, is then refused by name, never settled as an enrollment.
func NewOTPConfirmationConsumerRecoverer(enrollment, replacement *OTPEnrollmentConfirmationService) (*OTPConfirmationConsumerRecoverer, error) {
	if enrollment.UserAnonymizeOTPConsumerOperations() == nil || replacement != nil && replacement.UserAnonymizeOTPConsumerOperations() == nil || enrollment == replacement {
		return nil, invalidEnrollment()
	}
	return &OTPConfirmationConsumerRecoverer{enrollment: enrollment, replacement: replacement}, nil
}

// OTPConfirmationDispatchError names a pending OTP confirmation that no
// composed owner can take: its binding names no OTP factor, or, without the
// replacement owner, a factor no enrollment created. It is a ForbiddenError
// and does not clear on retry.
type OTPConfirmationDispatchError struct{ CommandID identity.CommandID }

func (e OTPConfirmationDispatchError) Error() string {
	return "mfa: pending OTP confirmation " + string(e.CommandID) + " names no OTP factor a composed owner can take"
}

// Unwrap keeps the definite refusal class.
func (OTPConfirmationDispatchError) Unwrap() error { return identity.ForbiddenError{} }

// UserAnonymizeOTPConsumerOperations returns the shared confirmation
// operation.
func (r *OTPConfirmationConsumerRecoverer) UserAnonymizeOTPConsumerOperations() []identity.FeatureOperation {
	if r == nil || r.enrollment == nil {
		return nil
	}
	return []identity.FeatureOperation{otpConfirmationOperation()}
}

// RecoverUserAnonymizeOTPConsumer reads the pending command's binding and the
// factor it names, in this very transaction, and recovers through the owner
// of that factor's kind. The kind can't race: a factor's replaces_factor_id
// is set at insert and never changes, so a concurrent settlement can only
// end the command, which the chosen owner's kernel recovery then answers
// from its stored terminal. The read takes no row lock, so it adds no lock
// ahead of the order the confirmation and kernel recovery already take.
func (r *OTPConfirmationConsumerRecoverer) RecoverUserAnonymizeOTPConsumer(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope, original identity.CommandID, selection kernel.UserAnonymizeConsumerSelection, owner kernel.UserAnonymizeOTPConsumerOwner) (kernel.UserAnonymizeOTPConsumerRecoveryResult, error) {
	if r.UserAnonymizeOTPConsumerOperations() == nil {
		return kernel.UserAnonymizeOTPConsumerRecoveryResult{}, invalidEnrollment()
	}
	b, err := kernel.ReadAbandonedFeatureBinding(ctx, tx, original, kernel.FeatureRegistration{Contributor: kernel.ContributorDescriptor{Owner: "identity/mfa/postgres", ContractID: "identity.mfa", Version: 1}, Operation: otpConfirmationOperation()})
	if errors.Is(err, kernel.ErrAbandonedFeatureSettled) {
		// Settled since the worker selected it: its stored terminal answers
		// any replay, and the next pass no longer sees it pending.
		return kernel.UserAnonymizeOTPConsumerRecoveryResult{}, nil
	}
	var live identity.InProgressError
	if errors.As(err, &live) {
		return kernel.UserAnonymizeOTPConsumerRecoveryResult{Receipt: identity.CommandResult{Outcome: identity.CommitOutcomeInProgress, RetryAfter: live.RetryAfter}}, nil
	}
	if err != nil {
		return kernel.UserAnonymizeOTPConsumerRecoveryResult{}, err
	}
	if b.TenantID != scope.TenantID || b.UserID != scope.UserID {
		return kernel.UserAnonymizeOTPConsumerRecoveryResult{}, identity.ForbiddenError{}
	}
	if r.replacement == nil {
		// Without the replacement owner, only an enrollment's own factor may
		// reach the enrollment owner; the replacement columns may not exist.
		if err := otpConfirmationEnrolls(ctx, tx, b, original); err != nil {
			return kernel.UserAnonymizeOTPConsumerRecoveryResult{}, err
		}
		return r.enrollment.RecoverUserAnonymizeOTPConsumer(ctx, tx, scope, original, selection, owner)
	}
	replacement, err := pendingOTPConfirmationReplaces(ctx, tx, b, original)
	if err != nil {
		return kernel.UserAnonymizeOTPConsumerRecoveryResult{}, err
	}
	if replacement {
		return r.replacement.RecoverUserAnonymizeOTPConsumer(ctx, tx, scope, original, selection, owner)
	}
	return r.enrollment.RecoverUserAnonymizeOTPConsumer(ctx, tx, scope, original, selection, owner)
}

// pendingOTPConfirmationReplaces reads the OTP factor b names and reports
// whether it replaces another factor. Any existing row routes, whatever its
// state: an abandoned confirmation whose factor was since expired by the
// replacement sweep, reset by an administrator or erased is exactly what
// recovery must settle, and the chosen owner's kernel recovery judges the
// state. A missing factor, or a record ID that is no factor ID, refuses with
// OTPConfirmationDispatchError.
func pendingOTPConfirmationReplaces(ctx context.Context, tx pgx.Tx, b identity.CommandBinding, original identity.CommandID) (bool, error) {
	refuse := OTPConfirmationDispatchError{CommandID: original}
	if _, err := identity.ParseCommandID(b.RecordID); err != nil || b.RecordID == string(b.UserID) {
		return false, refuse
	}
	var replaces bool
	err := tx.QueryRow(ctx, `SELECT replaces_factor_id IS NOT NULL FROM identity_mfa.otp_factors WHERE tenant_id=$1 AND user_id=$2 AND factor_id=$3`, string(b.TenantID), string(b.UserID), b.RecordID).Scan(&replaces)
	if errors.Is(err, pgx.ErrNoRows) && ctx.Err() == nil {
		return false, refuse
	}
	if err != nil {
		return false, identity.UnavailableError{}
	}
	return replaces, nil
}

// otpConfirmationEnrolls requires the OTP factor b names to have been created
// by an enrollment. A replacement factor is created by the factor update, so
// a confirmation of one is refused by name when no replacement owner is
// composed. It reads only base columns, present with or without replacement
// storage.
func otpConfirmationEnrolls(ctx context.Context, tx pgx.Tx, b identity.CommandBinding, original identity.CommandID) error {
	refuse := OTPConfirmationDispatchError{CommandID: original}
	if _, err := identity.ParseCommandID(b.RecordID); err != nil || b.RecordID == string(b.UserID) {
		return refuse
	}
	var purpose string
	err := tx.QueryRow(ctx, `SELECT created_purpose FROM identity_mfa.otp_factors WHERE tenant_id=$1 AND user_id=$2 AND factor_id=$3`, string(b.TenantID), string(b.UserID), b.RecordID).Scan(&purpose)
	if errors.Is(err, pgx.ErrNoRows) && ctx.Err() == nil {
		return refuse
	}
	if err != nil {
		return identity.UnavailableError{}
	}
	if purpose != "identity.mfa.enable" {
		return refuse
	}
	return nil
}
