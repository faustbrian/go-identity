package postgres

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
)

// CreationRecoveryDeadlineConfig opts creation recovery into operator alerting.
// MaximumAge is positive and microsecond-exact, measured from the journal's
// original primary-created timestamp, never a lease renewal or process clock.
// Alert must honor its bounded context and support concurrent calls. It runs
// only after the recovery transaction has closed and receives no Work or secret.
// Repeated overdue recoveries repeat the alert; the operator's sink owns dedupe.
// The configuration is copied on construction; nil leaves this profile disabled.
type CreationRecoveryDeadlineConfig struct {
	MaximumAge time.Duration
	Alert      func(context.Context, CreationRecoveryAlert) error
}

// Format hides the runtime callback from diagnostics.
func (CreationRecoveryDeadlineConfig) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.CreationRecoveryDeadlineConfig(redacted)"))
}

// MarshalJSON rejects serialization of runtime alert composition.
func (CreationRecoveryDeadlineConfig) MarshalJSON() ([]byte, error) {
	return nil, coordinatorError()
}

// CreationRecoveryAlert identifies an unresolved creation past its recovery
// deadline. Correlation is for trusted operator routing, not caller authority.
// Times come from the primary journal and primary clock. The value carries no
// user, actor, attribute, fingerprint, credential or command-plan payload.
// Explicit field access is available to the alert sink; diagnostics redact it.
type CreationRecoveryAlert struct {
	CommandID  identity.CommandID
	TenantID   identity.TenantID
	StartedAt  time.Time
	Deadline   time.Time
	ObservedAt time.Time
}

// Format redacts correlation metadata in ordinary diagnostic formatting.
func (CreationRecoveryAlert) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.CreationRecoveryAlert(redacted)"))
}

// MarshalJSON requires an alert sink to select its own permitted routing fields.
func (CreationRecoveryAlert) MarshalJSON() ([]byte, error) { return nil, coordinatorError() }

func validCreationRecoveryDeadline(config CreationRecoveryDeadlineConfig) bool {
	return config.MaximumAge > 0 && config.MaximumAge%time.Microsecond == 0 && config.Alert != nil
}

func creationRecoveryDeadlineAlert(binding identity.CommandBinding, started, observed time.Time, maximumAge time.Duration) (CreationRecoveryAlert, bool, error) {
	if started.IsZero() || observed.IsZero() || observed.Before(started) {
		return CreationRecoveryAlert{}, false, identity.UnavailableError{}
	}
	deadline := started.Add(maximumAge)
	if observed.Before(deadline) {
		return CreationRecoveryAlert{}, false, nil
	}
	return CreationRecoveryAlert{CommandID: binding.CommandID, TenantID: binding.TenantID, StartedAt: started, Deadline: deadline, ObservedAt: observed}, true, nil
}

func (o *CreationUnitOfWork) checkCreationRecoveryDeadline(ctx context.Context, result identity.CommandResult) (identity.CommandResult, error) {
	key, _ := base64.RawURLEncoding.DecodeString(string(result.Binding.CommandID))
	var started, now time.Time
	err := o.coordinator.pool.Raw().QueryRow(ctx, `SELECT created_at,clock_timestamp() FROM identity.commands
WHERE command_id=$1 AND tenant_id=$2 AND purpose=$3 AND state='pending'`, key, string(result.Binding.TenantID), result.Binding.OperationID).Scan(&started, &now)
	if errors.Is(err, pgx.ErrNoRows) {
		// Another recovery may have terminalized since our closed transaction.
		// The earlier pending observation grants no authority and needs a retry;
		// it must not emit a stale alert about a now-terminal command.
		return result, nil
	}
	if err != nil {
		return result, readFailure(ctx, err)
	}
	alert, due, err := creationRecoveryDeadlineAlert(result.Binding, started, now, o.recoveryDeadline.MaximumAge)
	if err != nil || !due {
		return result, err
	}
	if err := invokeCreationRecoveryAlert(ctx, o.recoveryDeadline.Alert, alert); err != nil {
		return result, err
	}
	// An alert is not noncommit evidence. Keep the original pending outcome and
	// ownership, but make the core service fail closed instead of retrying it as
	// an ordinary within-budget operation.
	return result, identity.UnavailableError{}
}

func invokeCreationRecoveryAlert(ctx context.Context, callback func(context.Context, CreationRecoveryAlert) error, alert CreationRecoveryAlert) (err error) {
	defer func() {
		if recover() != nil {
			err = identity.UnavailableError{}
		}
	}()
	if err := ctx.Err(); err != nil {
		return readFailure(ctx, err)
	}
	if err := callback(ctx, alert); err != nil {
		return identity.UnavailableError{}
	}
	if err := ctx.Err(); err != nil {
		return readFailure(ctx, err)
	}
	return nil
}
