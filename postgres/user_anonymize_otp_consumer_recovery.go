package postgres

import (
	"context"
	"encoding/base64"
	"fmt"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
)

const anonymizeOTPOwner = "identity/otp"

// UserAnonymizeOTPConsumerOwner is the registered OTP reservation owner. In
// the caller's transaction it must lock the one challenge that original
// reserves, confirm that challenge's subject is the scope's user and return
// its challenge ID; anything else is an error. The lock is held until the
// caller's transaction ends, so the binding cannot change before rollback.
type UserAnonymizeOTPConsumerOwner interface {
	LockUserAnonymizeOTPConsumer(ctx context.Context, tx pgx.Tx, scope UserAnonymizeCascadeScope, original identity.CommandID) (string, error)
}

// UserAnonymizeOTPConsumerRecoveryResult is the original consuming command's
// receipt after recovery. Held discloses no receipt. InProgress means the
// command still holds a live lease and nothing changed.
type UserAnonymizeOTPConsumerRecoveryResult struct {
	Held    bool
	Receipt identity.CommandResult
}

// Format withholds original identity and recovery state from diagnostics.
func (UserAnonymizeOTPConsumerRecoveryResult) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("postgres.UserAnonymizeOTPConsumerRecoveryResult(redacted)"))
}

// RecoverUserAnonymizeOTPConsumer settles one pending OTP consuming command
// that reserved a challenge of a user under a pending anonymization. It is for
// the trusted anonymization worker only and discloses nothing: the admission,
// not a caller policy, authorizes it.
//
// Call it first in a finite borrowed primary transaction. It locks the exact
// pending admission for identity/otp (a hold returns Held), then lets owner
// lock and confirm the user's reserved challenge, then runs the existing
// journal recovery for original with no-wait claim and journal locks. A live
// lease returns InProgress without change; an expired lease takes the
// existing recovery fence and the registered contributor's own recovery,
// which rolls the reservation back and ends the journal aborted. No rollback
// logic is added here. A repeat after settlement returns the same terminal
// receipt. The caller commits on success and rolls back every error.
func (c *Coordinator) RecoverUserAnonymizeOTPConsumer(ctx context.Context, tx pgx.Tx, scope UserAnonymizeCascadeScope, original identity.CommandID, selection UserAnonymizeConsumerSelection, owner UserAnonymizeOTPConsumerOwner) (UserAnonymizeOTPConsumerRecoveryResult, error) {
	var zero UserAnonymizeOTPConsumerRecoveryResult
	invalid := identity.InvalidInputError{Field: "user_anonymize_otp_consumer_recovery"}
	if ctx == nil || nilQueryDependency(tx) || c == nil || nilQueryDependency(owner) {
		return zero, invalid
	}
	if _, bounded := ctx.Deadline(); !bounded {
		return zero, invalid
	}
	if err := ctx.Err(); err != nil {
		return zero, readFailure(ctx, err)
	}
	if _, err := identity.ParseCommandID(string(original)); err != nil || selection.ID != anonymizeOTPOwner ||
		c.registry == nil || c.leaseDuration <= 0 || c.leaseDuration > time.Minute {
		return zero, invalid
	}
	call, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	nested, err := tx.Begin(call)
	if err != nil || nilQueryDependency(nested) {
		return zero, readFailure(call, err)
	}
	closed := false
	defer func() {
		if !closed {
			//glippy:ignore context/no-background -- roll back the owned savepoint even after caller cancellation.
			cleanup, stop := context.WithTimeout(context.WithoutCancel(ctx), time.Second)
			defer stop()
			_ = nested.Rollback(cleanup)
		}
	}()
	admission, err := LockUserAnonymizeConsumerAdmission(call, nested, scope, selection)
	if err != nil {
		return zero, err
	}
	if admission.Held {
		if err := nested.Rollback(call); err != nil {
			return zero, readFailure(call, err)
		}
		closed = true
		return UserAnonymizeOTPConsumerRecoveryResult{Held: true}, nil
	}
	challenge, err := owner.LockUserAnonymizeOTPConsumer(call, nested, scope, original)
	if err != nil {
		return zero, err
	}
	key, _ := base64.RawURLEncoding.Strict().DecodeString(string(original))
	observed, err := readRecoveryObservation(call, nested, key)
	if err != nil {
		return zero, readFailure(call, err)
	}
	binding, feature, err := decodeObservedScope(observed.scope)
	if err != nil || feature == nil || binding.TenantID != scope.TenantID || binding.CommandID != original {
		return zero, identity.ForbiddenError{}
	}
	// Only an OTP consuming plan for exactly the owner-confirmed challenge.
	check := func(o commandObservation) error {
		b, f, err := decodeObservedScope(o.scope)
		if err != nil || f == nil || b != binding || len(o.fingerprint) != 32 {
			return identity.ForbiddenError{}
		}
		p, err := decodeFeaturePlan(b, [32]byte(o.fingerprint), o.plan)
		if err != nil || p.OTP == nil || p.OTP.Mode != OTPConsume || p.OTP.ChallengeID != challenge {
			return identity.ForbiddenError{}
		}
		return nil
	}
	query := identity.RecoveryQuery{CommandID: original, TenantID: binding.TenantID, UserID: binding.UserID,
		ActorID: binding.ActorID, ActorKind: binding.ActorKind, OperationID: binding.OperationID, RecordID: binding.RecordID,
		AnonymousFlowID: binding.AnonymousFlowID, LinkMode: binding.LinkMode}
	result, err := c.recoverCommandInTransaction(call, nested, query, check, nil)
	if err == nil && result.Outcome == identity.CommitOutcomeInProgress {
		if rollbackErr := nested.Rollback(call); rollbackErr != nil {
			return zero, readFailure(call, rollbackErr)
		}
		closed = true
		return UserAnonymizeOTPConsumerRecoveryResult{Receipt: result}, nil
	}
	terminal := result.Outcome == identity.CommitOutcomeNotCommitted || result.Outcome == identity.CommitOutcomeCommitted
	if !terminal || err != nil && result.Outcome != identity.CommitOutcomeNotCommitted {
		return zero, readFailure(call, err)
	}
	if err := nested.Commit(call); err != nil {
		return zero, readFailure(call, err)
	}
	closed = true
	return UserAnonymizeOTPConsumerRecoveryResult{Receipt: result}, nil
}
