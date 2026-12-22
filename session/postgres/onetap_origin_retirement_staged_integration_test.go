//go:build integration

package postgres

import (
	"bytes"
	"context"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	migrations "github.com/faustbrian/go-migrations/v3"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// These cases stage the original flow with the same storage write that
// StageAssertionOneTapStartPreAuth performs, then race retirement against the
// real assertion callback reserve/finalize writers on that row.
func TestOneTapPreAuthRetirementAgainstStagedStartAndCallback(t *testing.T) {
	ctx, pool, _ := anonymousSessionDatabase(t)
	c := Config{Schema: "session_store", MaximumDuration: time.Second}
	for _, source := range []migrations.Source{PreAuthMigrationSource{Schema: c.Schema, Version: 25}, PreAuthIssueMigrationSource{Schema: c.Schema, Version: 26}, OneTapStartPreAuthMigrationSource{Schema: c.Schema, Version: 27, ValidationVersion: 28}} {
		history, err := source.Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, step := range history {
			if _, err := pool.Raw().Exec(ctx, step.UpSQL()); err != nil {
				t.Fatal(err)
			}
		}
	}
	type flow struct {
		scope    kernel.OneTapOriginRetirementScope
		original identity.CommandBinding
		record   session.PreAuthTransaction
		provider session.PreAuthProviderBinding
		callback PreAuthUse
	}
	staged := func(t *testing.T) flow {
		t.Helper()
		scope, original, record, provider := oneTapRetirementPreAuthFixture(t)
		id, err := identity.NewCommandID()
		if err != nil {
			t.Fatal(err)
		}
		original.CommandID, original.CorrelationID = id, string(id)
		scope.OriginCommandID = id
		retirement, err := identity.NewCommandID()
		if err != nil {
			t.Fatal(err)
		}
		scope.RetirementCommand, scope.Fingerprint, scope.ExecutionGeneration = identity.CommandBinding{CommandID: retirement}, [32]byte{43}, 1
		raw := mustCommandBytes(t, id)
		if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields) VALUES($1,$2,$3,$4,1,$5)`, raw, string(original.TenantID), original.OperationID, make([]byte, 32), []byte{0xa0}); err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.commands(command_id,tenant_id,purpose) VALUES($1,$2,$3)`, raw, string(original.TenantID), original.OperationID); err != nil {
			t.Fatal(err)
		}
		tx, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback(ctx)
		if err := stagePreAuthIssue(ctx, preAuthTestTx{tx}, c, original, record, provider); err != nil {
			t.Fatal("stage original One Tap Start", err)
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
		callbackID, err := identity.NewCommandID()
		if err != nil {
			t.Fatal(err)
		}
		callback := original
		callback.CommandID, callback.OperationID, callback.SchemaID = callbackID, "identity.oauth.onetap-callback", "oauth-onetap-callback-v1"
		return flow{scope, original, record, provider, PreAuthUse{Command: callback, Fingerprint: [32]byte{29}, Generation: 1}}
	}
	retire := func(ctx context.Context, q PreAuthWriter[pgx.Rows], f flow) error {
		return retireOneTapPreAuth(ctx, q, f.scope, c, f.original, f.record, f.provider)
	}
	retireCommitted := func(t *testing.T, f flow) error {
		t.Helper()
		tx, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback(ctx)
		if err := retire(ctx, preAuthTestTx{tx}, f); err != nil {
			return err
		}
		return tx.Commit(ctx)
	}
	state := func(t *testing.T, f flow) (string, []byte) {
		t.Helper()
		var current string
		var record []byte
		if err := pool.Raw().QueryRow(ctx, `SELECT state,record FROM session_store.preauth_transactions WHERE tenant_id=$1 AND flow_id=$2`, string(f.scope.TenantID), string(f.scope.FlowID)).Scan(&current, &record); err != nil {
			t.Fatal(err)
		}
		return current, record
	}

	settled := func(t *testing.T, scope kernel.OneTapOriginRetirementScope) (bool, error) {
		t.Helper()
		tx, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback(ctx)
		return oneTapOriginPreAuthSettled(ctx, preAuthTestTx{tx}, scope, c)
	}

	t.Run("settled state follows the exact original", func(t *testing.T) {
		live, finalized := staged(t), staged(t)
		if done, err := settled(t, live.scope); err != nil || done {
			t.Fatal("live issued original reported settled", done, err)
		}
		foreign := live.scope
		foreign.OriginCommandID = finalized.scope.OriginCommandID
		if _, err := settled(t, foreign); err == nil {
			t.Fatal("foreign Start command read another original's state")
		}
		missing := live.scope
		missing.FlowID = identity.PreAuthTransactionID(finalized.callback.Command.CommandID)
		if _, err := settled(t, missing); err == nil {
			t.Fatal("missing original reported a state")
		}
		tx, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback(ctx)
		if err := ReserveAssertionOneTapPreAuth(ctx, preAuthTestTx{tx}, c, finalized.record, finalized.provider, finalized.callback); err != nil {
			t.Fatal(err)
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
		if done, err := settled(t, finalized.scope); err != nil || done {
			t.Fatal("reserved original reported settled", done, err)
		}
		tx, err = pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if err := FinalizeAssertionOneTapPreAuth(ctx, preAuthTestTx{tx}, c, finalized.record, finalized.provider, finalized.callback); err != nil {
			t.Fatal(err)
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
		if done, err := settled(t, finalized.scope); err != nil || !done {
			t.Fatal("callback-consumed original was not settled", done, err)
		}
		if err := retireCommitted(t, live); err != nil {
			t.Fatal(err)
		}
		if _, err := settled(t, live.scope); err == nil {
			t.Fatal("the retiring command read its own retirement as settled by another")
		}
		competing := live.scope
		competing.RetirementCommand.CommandID = live.callback.Command.CommandID
		if done, err := settled(t, competing); err != nil || !done {
			t.Fatal("original retired by another command was not settled", done, err)
		}
	})

	t.Run("own uncommitted retirement is not settled by another", func(t *testing.T) {
		f := staged(t)
		tx, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback(ctx)
		if err := retire(ctx, preAuthTestTx{tx}, f); err != nil {
			t.Fatal("retire original", err)
		}
		if done, err := oneTapOriginPreAuthSettled(ctx, preAuthTestTx{tx}, f.scope, c); err == nil || done {
			t.Fatal("same-Work retirement was misreported as settled by another command", done, err)
		}
	})

	t.Run("foreign tenant cannot read the original", func(t *testing.T) {
		f := staged(t)
		foreign := f.scope
		foreign.TenantID = "foreign-tenant"
		if done, err := settled(t, foreign); err == nil || done {
			t.Fatal("foreign tenant read the original settlement", done, err)
		}
	})

	t.Run("staged original retires once and replay is denied", func(t *testing.T) {
		f := staged(t)
		_, before := state(t, f)
		if err := retireCommitted(t, f); err != nil {
			t.Fatal("staged original did not retire", err)
		}
		if err := retireCommitted(t, f); err == nil {
			t.Fatal("replayed retirement succeeded twice")
		}
		other := f
		other.scope.RetirementCommand.CommandID = f.callback.Command.CommandID
		if err := retireCommitted(t, other); err == nil {
			t.Fatal("another retirement command claimed a terminal original")
		}
		current, after := state(t, f)
		if current != "consumed" || !bytes.Equal(before, after) {
			t.Fatal("retirement changed the original record or left it live", current)
		}
		if status, err := readPreAuthIssueEvidence(ctx, pool.Raw(), c, f.original); err != nil || status != kernel.RecoveryCommitted {
			t.Fatal("retirement changed original issuance evidence", status, err)
		}
	})

	t.Run("interrupted callback reservation is retired", func(t *testing.T) {
		f := staged(t)
		tx, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback(ctx)
		if err := ReserveAssertionOneTapPreAuth(ctx, preAuthTestTx{tx}, c, f.record, f.provider, f.callback); err != nil {
			t.Fatal("reserve original callback", err)
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
		if err := retireCommitted(t, f); err != nil {
			t.Fatal("reserved original did not retire", err)
		}
		finalize, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer finalize.Rollback(ctx)
		if err := FinalizeAssertionOneTapPreAuth(ctx, preAuthTestTx{finalize}, c, f.record, f.provider, f.callback); err == nil {
			t.Fatal("callback finalized a retired original")
		}
	})

	t.Run("callback holding the row lock wins and retirement is denied", func(t *testing.T) {
		f := staged(t)
		callbackConn, retireConn := acquireRetirementConn(t, ctx, pool), acquireRetirementConn(t, ctx, pool)
		callback, err := callbackConn.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer callback.Rollback(ctx)
		if err := ReserveAssertionOneTapPreAuth(ctx, preAuthTestTx{callback}, c, f.record, f.provider, f.callback); err != nil {
			t.Fatal("reserve original callback", err)
		}
		if err := FinalizeAssertionOneTapPreAuth(ctx, preAuthTestTx{callback}, c, f.record, f.provider, f.callback); err != nil {
			t.Fatal("finalize original callback", err)
		}
		result := make(chan error, 1)
		go func() {
			tx, err := retireConn.Begin(ctx)
			if err != nil {
				result <- err
				return
			}
			defer tx.Rollback(ctx)
			if err := retire(ctx, preAuthTestTx{tx}, f); err != nil {
				result <- err
				return
			}
			result <- tx.Commit(ctx)
		}()
		awaitRetirementLockWait(t, ctx, pool.Raw(), retireConn.Conn().PgConn().PID(), result)
		if err := callback.Commit(ctx); err != nil {
			t.Fatal(err)
		}
		if err := <-result; err == nil {
			t.Fatal("retirement consumed an original the callback already finalized")
		}
		if current, _ := state(t, f); current != "consumed" {
			t.Fatal("callback outcome was not retained", current)
		}
	})

	t.Run("committed retirement denies a later callback", func(t *testing.T) {
		f := staged(t)
		if err := retireCommitted(t, f); err != nil {
			t.Fatal("staged original did not retire", err)
		}
		tx, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback(ctx)
		if err := ReserveAssertionOneTapPreAuth(ctx, preAuthTestTx{tx}, c, f.record, f.provider, f.callback); err == nil {
			t.Fatal("callback reserved a retired original")
		}
		if err := FinalizeAssertionOneTapPreAuth(ctx, preAuthTestTx{tx}, c, f.record, f.provider, f.callback); err == nil {
			t.Fatal("callback finalized a retired original")
		}
	})
}

func acquireRetirementConn(t *testing.T, ctx context.Context, pool *database.Pool) *pgxpool.Conn {
	t.Helper()
	conn, err := pool.Raw().Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(conn.Release)
	return conn
}
