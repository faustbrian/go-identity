package postgres

import (
	"context"
	"encoding/base64"
	"errors"

	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
)

// TerminalReplayError returns the error the original attempt of an aborted
// terminal command returned, read from its journaled class through
// commandReceipt. Reservation and feature preparation keep returning a
// terminal replay as its persisted receipt without an error; an owner that
// answers a replay like its original attempt calls this after such a replay.
// Anything other than an aborted command of this binding, including a
// committed one or one that cannot be observed, is UnavailableError.
func (c *Coordinator) TerminalReplayError(ctx context.Context, b identity.CommandBinding) error {
	if c == nil || c.pool == nil || c.pool.Raw() == nil || ctx == nil {
		return identity.UnavailableError{}
	}
	key, err := base64.RawURLEncoding.Strict().DecodeString(string(b.CommandID))
	if err != nil || len(key) != 16 {
		return identity.UnavailableError{}
	}
	tx, err := c.pool.Raw().BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted, AccessMode: pgx.ReadOnly})
	if err != nil {
		return readFailure(ctx, err)
	}
	defer func() {
		//glippy:ignore context/no-background -- Rollback must survive caller cancellation; maximumDuration bounds this detached cleanup.
		cleanup, cancel := context.WithTimeout(context.Background(), c.maximumDuration)
		defer cancel()
		_ = tx.Rollback(cleanup)
	}()
	observed, err := readRecoveryObservation(ctx, tx, key)
	if err != nil {
		return readFailure(ctx, err)
	}
	if observed.state == nil || *observed.state != "aborted" {
		return identity.UnavailableError{}
	}
	result, err := commandReceipt(creationRecoveryQuery(b), observed, nil)
	if result.Binding != b || result.Outcome != identity.CommitOutcomeNotCommitted || err == nil {
		return identity.UnavailableError{}
	}
	return replayClassError(err)
}

// replayClassError is commandReceipt's class error as the original attempt
// returned it. A typed feature failure keeps its code, even though it
// unwraps to a conflict; a plain conflict drops the receipt's command ID, as
// Abort returned it without one. Every other class is unchanged.
func replayClassError(err error) error {
	var typed TypedFeatureFailureError
	if errors.As(err, &typed) {
		return typed
	}
	var conflict identity.ConflictError
	if errors.As(err, &conflict) {
		return identity.ConflictError{}
	}
	return err
}
