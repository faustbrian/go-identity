package velocity

import (
	"context"
	"errors"
	"slices"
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

// BindRecordedAttempt is called only when the concrete journal holds the
// caller's original attempt under a different counter fingerprint, such as
// after a policy change altered its dimension set. recorded is that row's
// authenticated original binding, never one rebuilt from the caller's command.
// retain must store only a complete committed snapshot for exactly that row.
func BindRecordedAttempt(recorded risk.CounterBinding, retain func(context.Context, []risk.Counter) error) (Attempt, error) {
	if !lowerHex64(recorded.Fingerprint) || len(recorded.Targets) == 0 || len(recorded.Targets) > 4 || recorded.Window <= 0 || retain == nil {
		return Attempt{}, risk.ErrInvalidVelocityRecovery
	}
	return Attempt{&attempt{recorded: cloneBinding(recorded), retainRecorded: retain}}, nil
}

func cloneBinding(b risk.CounterBinding) risk.CounterBinding {
	b.Targets = slices.Clone(b.Targets)
	for i := range b.Targets {
		b.Targets[i].Keys = slices.Clone(b.Targets[i].Keys)
	}
	return b
}

// RecoverPending is restricted to concrete owners by Go internal visibility.
// read must be the configured native owner's read-only complete terminal receipt
// reader, never its mutation executor. No caller-supplied result crosses this
// boundary. Current authority brackets receipt readback and original retention;
// one deadline bounds all stages and no primary lock spans native IO. A row
// the journal holds under a different fingerprint is refused; owners that can
// read a receipt from the recorded binding use RecoverRecordedPending.
func RecoverPending(ctx context.Context, j Journal, issuer risk.VelocityNativeIssuer, c risk.CounterCommand, timeout time.Duration, check func(context.Context, risk.CounterCommand) error, read func(context.Context, risk.CounterCommand) (risk.CounterResult, error)) (risk.CounterResult, error) {
	return recoverPending(ctx, j, issuer, c, timeout, check, read, nil)
}

// RecoverRecordedPending is RecoverPending that also resolves a row the journal
// holds under a different fingerprint. readRecorded reads the complete committed
// native receipt addressed by the recorded binding and returns its snapshot, or
// an error when the receipt is missing, pending, foreign or incomplete; the row
// then stays pending. Once resolved, the caller's differing command still fails
// with ErrInvalidCounterCommand; a retry with the original command replays.
func RecoverRecordedPending(ctx context.Context, j Journal, issuer risk.VelocityNativeIssuer, c risk.CounterCommand, timeout time.Duration, check func(context.Context, risk.CounterCommand) error, read func(context.Context, risk.CounterCommand) (risk.CounterResult, error), readRecorded func(context.Context, risk.CounterBinding) ([]risk.Counter, error)) (risk.CounterResult, error) {
	if readRecorded == nil {
		return risk.CounterResult{}, risk.ErrInvalidVelocityRecovery
	}
	return recoverPending(ctx, j, issuer, c, timeout, check, read, readRecorded)
}

func recoverPending(ctx context.Context, j Journal, issuer risk.VelocityNativeIssuer, c risk.CounterCommand, timeout time.Duration, check func(context.Context, risk.CounterCommand) error, read func(context.Context, risk.CounterCommand) (risk.CounterResult, error), readRecorded func(context.Context, risk.CounterBinding) ([]risk.Counter, error)) (risk.CounterResult, error) {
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
	if a.state != nil && a.state.retainRecorded != nil {
		return recoverRecorded(bounded, a.state, c, current, readRecorded)
	}
	if a.state == nil || a.state.retain == nil || a.state.command.Bindings().Fingerprint != c.Bindings().Fingerprint {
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

// recoverRecorded resolves the journal's original row from its own binding. It
// returns no result: the caller's command is not the recorded one, so success
// still reports ErrInvalidCounterCommand after the row stops being pending.
func recoverRecorded(bounded context.Context, a *attempt, c risk.CounterCommand, current func() error, readRecorded func(context.Context, risk.CounterBinding) ([]risk.Counter, error)) (risk.CounterResult, error) {
	r, b := a.recorded, c.Bindings()
	if readRecorded == nil || r.Tenant != b.Tenant || r.Operation != b.Operation || r.Phase != b.Phase || r.Attempt != b.Attempt || r.Fingerprint == b.Fingerprint {
		return risk.CounterResult{}, risk.ErrInvalidVelocityRecovery
	}
	if err := current(); err != nil {
		return risk.CounterResult{}, err
	}
	snapshot, err := readRecorded(bounded, cloneBinding(r))
	if err != nil {
		return risk.CounterResult{}, errors.Join(err, bounded.Err())
	}
	if !validRecordedSnapshot(r, snapshot) {
		return risk.CounterResult{}, risk.ErrVelocityRecoveryUnavailable
	}
	if err := current(); err != nil {
		return risk.CounterResult{}, err
	}
	retainErr := a.retainRecorded(bounded, slices.Clone(snapshot))
	return risk.CounterResult{}, errors.Join(risk.ErrInvalidCounterCommand, retainErr, current(), bounded.Err())
}

// validRecordedSnapshot holds a recorded receipt to the rules a committed
// CounterResult and authenticated journal history meet: one counter per
// distinct target dimension, a positive count, wire-exact times, a window of
// exactly the recorded length containing one shared observation time.
func validRecordedSnapshot(r risk.CounterBinding, snapshot []risk.Counter) bool {
	if len(snapshot) != len(r.Targets) {
		return false
	}
	seen := make(map[string]bool, len(snapshot))
	for i, c := range snapshot {
		target := false
		for _, t := range r.Targets {
			target = target || c.Kind == string(t.Dimension)
		}
		if !target || seen[c.Kind] || c.Value == 0 || c.Value > 9007199254740991 || !wireTime(c.ObservedAt) || !wireTime(c.WindowStartedAt) || !wireTime(c.WindowExpiresAt) || c.WindowExpiresAt.Sub(c.WindowStartedAt) != r.Window || c.ObservedAt.Before(c.WindowStartedAt) || !c.ObservedAt.Before(c.WindowExpiresAt) || i > 0 && !c.ObservedAt.Equal(snapshot[0].ObservedAt) {
			return false
		}
		seen[c.Kind] = true
	}
	return true
}

func wireTime(v time.Time) bool {
	return v.UnixMicro() > 0 && v.UnixMicro() <= 9007199254740991 && v.Equal(time.UnixMicro(v.UnixMicro()))
}

func lowerHex64(v string) bool {
	if len(v) != 64 {
		return false
	}
	for _, c := range []byte(v) {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}
