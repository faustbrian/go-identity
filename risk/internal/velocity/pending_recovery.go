package velocity

import (
	"context"
	"errors"
	"time"

	"github.com/faustbrian/go-identity/risk"
)

// BindPendingRecovery binds only the concrete primary's authenticated original
// receipt reader. It must close its transaction before returning and refuse
// missing or immutable noncommitted/unknown rows. A committed row may return its
// same receipt for exact idempotent retention; it grants no native dispatch.
func BindPendingRecovery(j Journal, original func(context.Context, risk.CounterCommand) (Attempt, error)) (Journal, error) {
	if j.state == nil || j.state.current != nil || j.state.recoverAttempt != nil || original == nil {
		return Journal{}, risk.ErrInvalidVelocityRecovery
	}
	bound := *j.state
	bound.recoverAttempt = original
	return Journal{&bound}, nil
}

// RecoverPending is restricted to concrete owners by Go internal visibility.
// read must be the configured native owner's read-only complete terminal receipt
// reader, never its mutation executor. No caller-supplied result crosses this
// boundary. Current authority brackets receipt readback and original retention;
// one deadline bounds all stages and no primary lock spans native IO.
func RecoverPending(ctx context.Context, j Journal, issuer risk.VelocityNativeIssuer, c risk.CounterCommand, timeout time.Duration, check func(context.Context, risk.CounterCommand) error, read func(context.Context, risk.CounterCommand) (risk.CounterResult, error)) (risk.CounterResult, error) {
	if ctx == nil || j.state == nil || j.state.current == nil || j.state.recoverAttempt == nil || check == nil || read == nil || timeout <= 0 || timeout > time.Minute {
		return risk.CounterResult{}, risk.ErrInvalidVelocityRecovery
	}
	if err := ctx.Err(); err != nil {
		return risk.CounterResult{}, err
	}
	if err := j.state.validate(c); err != nil {
		return risk.CounterResult{}, err
	}
	bounded, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	current := func() error {
		if err := bounded.Err(); err != nil {
			return err
		}
		if _, err := Current(bounded, j, issuer); err != nil {
			return errors.Join(err, bounded.Err())
		}
		if err := j.state.check(bounded, c); err != nil {
			return errors.Join(err, bounded.Err())
		}
		if err := check(bounded, c); err != nil {
			return errors.Join(err, bounded.Err())
		}
		return bounded.Err()
	}
	if err := current(); err != nil {
		return risk.CounterResult{}, err
	}
	a, err := j.state.recoverAttempt(bounded, c)
	if err != nil {
		return risk.CounterResult{}, errors.Join(err, bounded.Err())
	}
	if a.state == nil || a.state.command.Bindings().Fingerprint != c.Bindings().Fingerprint {
		return risk.CounterResult{}, risk.ErrInvalidVelocityRecovery
	}
	if err := current(); err != nil {
		return risk.CounterResult{}, err
	}
	result, err := read(bounded, c)
	if err != nil {
		return result, errors.Join(err, bounded.Err())
	}
	outcome, _, err := result.Declaration(c)
	if err != nil || outcome != risk.CounterCommitted {
		return risk.CounterResult{}, risk.ErrVelocityRecoveryUnavailable
	}
	if err := current(); err != nil {
		return result, err
	}
	retainErr := a.state.retain(bounded, result)
	return result, errors.Join(retainErr, current(), bounded.Err())
}
