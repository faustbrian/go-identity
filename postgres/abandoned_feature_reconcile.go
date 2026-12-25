package postgres

import (
	"context"
	"encoding/base64"
	"strings"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
)

// AbandonedFeatureCursor resumes a pass after the last selected command.
// The zero cursor starts at the oldest lease.
type AbandonedFeatureCursor struct {
	lease   time.Time
	command []byte
}

// AbandonedFeaturePage is one bounded page of a reconciliation pass. Next
// resumes after its last command; More reports whether the page was full.
type AbandonedFeaturePage struct {
	Originals []identity.CommandID
	Next      AbandonedFeatureCursor
	More      bool
}

// SelectAbandonedFeatureCommands locks up to limit (1..64) pending commands of
// exactly operationID whose lease has expired, in any tenant, in (lease,
// command) order after the cursor, skipping rows another worker or a live
// owner holds. It is for a trusted worker only. Each call examines at most
// limit rows; keep the returned cursor and resume from it on the next call
// (in the next transaction or worker tick) until More is false, then start
// again from the zero cursor. Commands that recovery refuses (another schema
// version, a would-be commit) are passed over and never hold back the ones
// after them, and no single call grows with the backlog. The locks
// last until the caller's transaction ends; recover each with
// RecoverAbandonedFeatureCommand on a coordinator that has the command's
// contributors registered. Install
// AbandonedPasswordCompletionIndexMigrationSource for the four password
// completion purposes.
func SelectAbandonedFeatureCommands(ctx context.Context, tx pgx.Tx, operationID string, after AbandonedFeatureCursor, limit int) (AbandonedFeaturePage, error) {
	var page AbandonedFeaturePage
	query, selectable := selectAbandonedFeatureCommandsSQL(operationID)
	if ctx == nil || nilQueryDependency(tx) || !selectable || limit < 1 || limit > 64 || (after.command == nil) != after.lease.IsZero() {
		return page, identity.InvalidInputError{Field: "abandoned_feature_selection"}
	}
	if _, bounded := ctx.Deadline(); !bounded {
		return page, identity.InvalidInputError{Field: "abandoned_feature_selection"}
	}
	call, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	var lease *time.Time
	if after.command != nil {
		lease = &after.lease
	}
	rows, err := tx.Query(call, query, lease, after.command, limit)
	if err != nil {
		return page, readFailure(call, err)
	}
	defer rows.Close()
	for rows.Next() {
		var key []byte
		var until time.Time
		if err := rows.Scan(&key, &until); err != nil || len(key) != 16 {
			return AbandonedFeaturePage{}, identity.UnavailableError{}
		}
		page.Originals = append(page.Originals, identity.CommandID(base64.RawURLEncoding.EncodeToString(key)))
		page.Next = AbandonedFeatureCursor{lease: until, command: key}
	}
	if err := rows.Err(); err != nil || call.Err() != nil {
		return AbandonedFeaturePage{}, readFailure(call, err)
	}
	if len(page.Originals) == 0 {
		page.Next = after
	}
	page.More = len(page.Originals) == limit
	return page, nil
}

// AbandonedFeatureRecovery is one abandoned command's outcome. Settled means
// it ended aborted or replayed a terminal receipt stored before the call;
// InProgress means its lease is live again and nothing changed.
type AbandonedFeatureRecovery struct {
	Settled, InProgress bool
}

// RecoverAbandonedFeatureCommand recovers one command selected by
// SelectAbandonedFeatureCommands, in its own savepoint, from its retained
// claim and plan with this coordinator's registered contributors. The
// command must belong to exactly feature, and an OTP plan must consume. It
// rolls the command back to an aborted terminal or replays a stored one; it
// never commits a new effect. An error leaves the command unchanged and the
// caller's transaction usable.
func (c *Coordinator) RecoverAbandonedFeatureCommand(ctx context.Context, tx pgx.Tx, original identity.CommandID, feature FeatureRegistration) (AbandonedFeatureRecovery, error) {
	var out AbandonedFeatureRecovery
	if ctx == nil || nilQueryDependency(tx) || c == nil || feature.Operation.OperationID == "" {
		return out, identity.InvalidInputError{Field: "abandoned_feature_recovery"}
	}
	check := func(o commandObservation) error {
		b, op, err := decodeObservedScope(o.scope)
		if err != nil || op == nil || *op != feature.Operation || b.CommandID != original {
			return identity.ForbiddenError{}
		}
		if len(o.plan) == 0 {
			return nil
		}
		if len(o.fingerprint) != 32 {
			return identity.ForbiddenError{}
		}
		p, err := decodeFeaturePlan(b, [32]byte(o.fingerprint), o.plan)
		if err != nil || p.Feature == nil || *p.Feature != feature || p.OTP != nil && p.OTP.Mode != OTPConsume {
			return identity.ForbiddenError{}
		}
		return nil
	}
	settled, inProgress, err := c.reconcileAbandonedFeatureCommand(ctx, tx, original, check)
	return AbandonedFeatureRecovery{Settled: settled, InProgress: inProgress}, err
}

func (c *Coordinator) reconcileAbandonedFeatureCommand(ctx context.Context, tx pgx.Tx, original identity.CommandID, check func(commandObservation) error) (settled, inProgress bool, err error) {
	call, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	nested, err := tx.Begin(call)
	if err != nil || nilQueryDependency(nested) {
		return false, false, readFailure(call, err)
	}
	_, settle, err := c.recoverPendingInSavepoint(call, nested, "", original, check)
	if err != nil || !settle {
		//glippy:ignore context/no-background -- roll back the owned savepoint even after caller cancellation.
		cleanup, stop := context.WithTimeout(context.WithoutCancel(ctx), time.Second)
		defer stop()
		if rollbackErr := nested.Rollback(cleanup); rollbackErr != nil && err == nil {
			err = readFailure(cleanup, rollbackErr)
		}
		return false, err == nil, err
	}
	if err := nested.Commit(call); err != nil {
		return false, false, readFailure(call, err)
	}
	return true, false, nil
}

// selectAbandonedFeatureCommandsSQL returns a statement with the purpose as a
// literal, so every plan (custom or cached generic) can prove a partial
// index's purpose predicate, such as the four password completion purposes'.
// Only lower-case identifier operation IDs are accepted, so the literal needs
// no quoting.
func selectAbandonedFeatureCommandsSQL(operationID string) (string, bool) {
	if len(operationID) < 1 || len(operationID) > 128 || strings.IndexFunc(operationID, func(r rune) bool {
		return (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '.' && r != '-' && r != '_'
	}) >= 0 {
		return "", false
	}
	return `SELECT command_id,lease_until FROM identity.commands
 WHERE purpose='` + operationID + `' AND state='pending' AND lease_until<clock_timestamp()
 AND ($1::timestamptz IS NULL OR (lease_until,command_id)>($1::timestamptz,$2::bytea))
 ORDER BY lease_until,command_id LIMIT $3 FOR UPDATE SKIP LOCKED`, true
}
