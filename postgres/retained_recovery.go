package postgres

import (
	"context"
	"encoding/base64"
	"errors"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
)

// recoverPendingInSavepoint recovers one command from its retained claim and
// plan, with no caller binding, inside the caller's open savepoint nested.
// The caller owns Begin, Rollback and Commit, and any locks it took first.
// tenant, when non-empty, must equal the retained binding's tenant.
//
// It may only roll the command back (NotCommitted) or replay a terminal
// receipt that was already stored before the call. Kernel recovery already
// refuses committed participant evidence for a pending command as
// unavailable (recoverCommandInTransactionForTOTPUnattached requires every
// participant to report RecoveryNotCommitted). As defence in depth, if
// recovery ever reported Committed for a command that was still pending,
// this fails closed with a ConflictError and the caller rolls the savepoint
// back: a rebuilt or unattended coordinator never commits under the
// original actor.
//
// settle reports whether the caller must commit the savepoint: true for a
// NotCommitted or replayed terminal result (NotCommitted with an error is the
// contributor's own rollback and still settles); false with InProgress for a
// live lease. Any other error requires rollback.
func (c *Coordinator) recoverPendingInSavepoint(ctx context.Context, nested pgx.Tx, tenant identity.TenantID, original identity.CommandID, check func(commandObservation) error) (result identity.CommandResult, settle bool, err error) {
	invalid := identity.InvalidInputError{Field: "retained_command_recovery"}
	if ctx == nil || nilQueryDependency(nested) || c == nil || check == nil {
		return result, false, invalid
	}
	if _, bounded := ctx.Deadline(); !bounded {
		return result, false, invalid
	}
	if err := ctx.Err(); err != nil {
		return result, false, readFailure(ctx, err)
	}
	if _, err := identity.ParseCommandID(string(original)); err != nil || c.registry == nil || c.leaseDuration <= 0 || c.leaseDuration > time.Minute {
		return result, false, invalid
	}
	call, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	key, _ := base64.RawURLEncoding.Strict().DecodeString(string(original))
	observed, err := readRecoveryObservation(call, nested, key)
	if err != nil {
		return result, false, readFailure(call, err)
	}
	binding, feature, err := decodeObservedScope(observed.scope)
	if err != nil || feature == nil || binding.CommandID != original || tenant != "" && binding.TenantID != tenant {
		return result, false, identity.ForbiddenError{}
	}
	storedCommitted := observed.state != nil && *observed.state == "committed"
	query := identity.RecoveryQuery{CommandID: original, TenantID: binding.TenantID, UserID: binding.UserID,
		ActorID: binding.ActorID, ActorKind: binding.ActorKind, OperationID: binding.OperationID, RecordID: binding.RecordID,
		AnonymousFlowID: binding.AnonymousFlowID, LinkMode: binding.LinkMode}
	result, err = c.recoverCommandInTransaction(call, nested, query, check, nil)
	settle, err = retainedRecoverySettlement(storedCommitted, result, err)
	if err != nil {
		return identity.CommandResult{}, false, retainedRecoveryFailure(call, err)
	}
	return result, settle, nil
}

// retainedRecoverySettlement is the shared terminal rule. A live lease
// (InProgress) does not settle. NotCommitted settles, even with the
// contributor's own rollback error. Committed settles only when the command
// was already committed before the call; a new commit is a ConflictError.
func retainedRecoverySettlement(storedCommitted bool, result identity.CommandResult, err error) (bool, error) {
	switch {
	case err == nil && result.Outcome == identity.CommitOutcomeInProgress:
		return false, nil
	case result.Outcome == identity.CommitOutcomeCommitted && !storedCommitted:
		return false, identity.ConflictError{}
	case result.Outcome == identity.CommitOutcomeNotCommitted:
		return true, nil
	case result.Outcome == identity.CommitOutcomeCommitted && err == nil:
		return true, nil
	case err != nil:
		return false, err
	default:
		return false, identity.UnavailableError{}
	}
}

// retainedRecoveryFailure keeps a typed refusal (a refused new commit, a
// check mismatch, invalid input) so a worker can skip it rather than retry,
// and reports this coordinator's registration refusal as forbidden. The
// command stays retained either way, so a later pass examines it again, for
// example after a rolling upgrade registers the missing owner. Context and
// database failures stay unavailable.
func retainedRecoveryFailure(ctx context.Context, err error) error {
	if errors.As(err, new(recoveryRefusal)) {
		return identity.ForbiddenError{}
	}
	var conflict identity.ConflictError
	var forbidden identity.ForbiddenError
	var invalid identity.InvalidInputError
	if errors.As(err, &conflict) || errors.As(err, &forbidden) || errors.As(err, &invalid) {
		return err
	}
	return readFailure(ctx, err)
}

// recoveryRefusal is a recovery refusal decided by this coordinator's
// registration: the retained plan does not admit (including an account-link
// candidate), the admitted plan lacks its account-link, unlink or identifier
// attach owner, or a required recovery, release, OTP or CAPTCHA owner is not
// registered. Public recovery still reports it as unavailable, since a
// rolling upgrade can register the owner later; retainedRecoveryFailure
// reports it as forbidden. The retained account-link refusal read stays
// unavailable: it mixes database reads with decoding.
type recoveryRefusal struct{}

func (recoveryRefusal) Error() string { return identity.UnavailableError{}.Error() }

// Is and As keep every UnavailableError check on public recovery paths true.
func (recoveryRefusal) Is(target error) bool { return target == error(identity.UnavailableError{}) }

func (recoveryRefusal) As(target any) bool {
	unavailable, ok := target.(*identity.UnavailableError)
	if ok {
		*unavailable = identity.UnavailableError{}
	}
	return ok
}
