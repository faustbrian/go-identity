//go:build integration

package postgres

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
)

// These two schedules exercise the real global arbiter and its pending journal
// for the retained original's exact ID/tenant/operation. They prove kernel
// reservation/refusal, not Password cryptography or a reset execution. The only
// principal is the existing native fixture's initiating service and recipient.
func TestUserAnonymizePhoneResetRequestHistoricalInputRetirementClaimContention(t *testing.T) {
	t.Run("original-reservation-wins", func(t *testing.T) {
		f := historicalPhoneRetirementNativeDatabase(t)
		request := historicalPhoneRetirementOriginalClaim(t, f)
		original := beginHistoricalPhoneRetirementContention(t, f)
		if disposition, err := lockCommandClaim(f.ctx, original, request, f.coordinator.keys); err != nil || disposition != claimNew {
			t.Fatal("original did not arbitrate its native identity", disposition, err)
		}
		if journal, err := reserveJournal(f.ctx, original, request, claimNew, [16]byte{1}, time.Minute); err != nil || journal.disposition != journalOwned {
			t.Fatal("original did not retain its native pending journal", err)
		}
		var retained []byte
		if err := original.QueryRow(f.ctx, `SELECT request_preparation_ciphertext FROM identity.request_key_mappings WHERE command_id=$1`, f.key).Scan(&retained); err != nil {
			t.Fatal(err)
		}
		retirement := beginHistoricalPhoneRetirementContention(t, f)
		retirementPID := retirement.Conn().PgConn().PID()
		call, cancel := context.WithTimeout(f.ctx, 4*time.Second)
		defer cancel()
		type outcome struct {
			status        UserAnonymizePhoneResetRequestHistoricalInputRetirement
			err, rollback error
		}
		finished := make(chan outcome, 1)
		joined := false
		defer func() {
			_ = rollbackPreparation(original)
			cancel()
			if !joined {
				<-finished
			}
		}()
		inputReads := 0
		traced := historicalPhoneRetirementNativeTracingTx{Tx: retirement, inputReads: &inputReads}
		go func() {
			status, err := f.coordinator.StageUserAnonymizePhoneResetRequestHistoricalInputRetirement(call, traced, f.scope, f.selection, f.original, f.owner)
			finished <- outcome{status: status, err: err, rollback: rollbackPreparation(retirement)}
		}()
		waitPhonePreparationRootLock(t, f.ctx, f.pool, retirementPID)
		assertHistoricalPhoneRetirementBlocker(t, f, retirementPID, original.Conn().PgConn().PID())
		if err := original.Commit(f.ctx); err != nil {
			t.Fatal("commit winning original reservation", err)
		}
		got := <-finished
		joined = true
		if got.status != 0 || !errors.As(got.err, new(identity.ConflictError)) || got.rollback != nil {
			t.Fatal("retirement adopted an already-arbitrated original", got.status, got.err, got.rollback)
		}
		if inputReads != 0 || f.owner.calls != 0 {
			t.Fatal("losing retirement inspected ciphertext or native codec")
		}
		var input, erased, marker []byte
		var retired bool
		var tenant, purpose, state string
		if err := f.pool.Raw().QueryRow(f.ctx, `SELECT r.request_preparation_ciphertext,r.request_preparation_erased_by,
 k.retired,k.phone_reset_request_preparation_retired_by,k.tenant_id,k.purpose,j.state
 FROM identity.request_key_mappings r JOIN identity.identity_command_id_claims k USING(command_id)
 JOIN identity.commands j ON (j.tenant_id,j.purpose,j.command_id)=(k.tenant_id,k.purpose,k.command_id)
 WHERE r.command_id=$1`, f.key).Scan(&input, &erased, &retired, &marker, &tenant, &purpose, &state); err != nil {
			t.Fatal("read winning original custody", err)
		}
		if !bytes.Equal(input, retained) || len(erased) != 0 || retired || len(marker) != 0 || tenant != string(f.scope.TenantID) || purpose != phoneResetRequestOutputPurpose || state != "pending" {
			t.Fatal("failed retirement changed ciphertext, original claim or pending journal")
		}
	})
	t.Run("retirement-refusal-wins", func(t *testing.T) {
		f := historicalPhoneRetirementNativeDatabase(t)
		request := historicalPhoneRetirementOriginalClaim(t, f)
		retirement := beginHistoricalPhoneRetirementContention(t, f)
		if got, err := f.coordinator.StageUserAnonymizePhoneResetRequestHistoricalInputRetirement(f.ctx, retirement, f.scope, f.selection, f.original, f.owner); err != nil || got != UserAnonymizePhoneResetRequestHistoricalInputRetirementStaged {
			t.Fatal("stage winning native retirement", got, err)
		}
		assertHistoricalPhoneRetirementNativeStaged(t, f.ctx, retirement, f.key, f.marker)
		original := beginHistoricalPhoneRetirementContention(t, f)
		originalPID := original.Conn().PgConn().PID()
		call, cancel := context.WithTimeout(f.ctx, 4*time.Second)
		defer cancel()
		type outcome struct {
			disposition   claimDisposition
			err, rollback error
		}
		finished := make(chan outcome, 1)
		joined := false
		defer func() {
			_ = rollbackPreparation(retirement)
			cancel()
			if !joined {
				<-finished
			}
		}()
		go func() {
			disposition, err := lockCommandClaim(call, original, request, f.coordinator.keys)
			finished <- outcome{disposition: disposition, err: err, rollback: rollbackPreparation(original)}
		}()
		waitPhonePreparationRootLock(t, f.ctx, f.pool, originalPID)
		assertHistoricalPhoneRetirementBlocker(t, f, originalPID, retirement.Conn().PgConn().PID())
		if err := retirement.Commit(f.ctx); err != nil {
			t.Fatal("commit winning native refusal and input disposition", err)
		}
		got := <-finished
		joined = true
		if got.err != nil || got.disposition != claimConflict || got.rollback != nil {
			t.Fatal("original arbiter did not read permanent native refusal", got.disposition, got.err, got.rollback)
		}
		check := beginHistoricalPhoneRetirementContention(t, f)
		assertHistoricalPhoneRetirementNativeStaged(t, f.ctx, check, f.key, f.marker)
		var found bool
		if err := check.QueryRow(f.ctx, `SELECT EXISTS(SELECT 1 FROM identity.commands
 WHERE (tenant_id,purpose,command_id)=($1,$2,$3))`, string(f.scope.TenantID), phoneResetRequestOutputPurpose, f.key).Scan(&found); err != nil {
			t.Fatal(err)
		}
		if found {
			t.Fatal("refused original acquired a journal")
		}
		if err := check.Rollback(f.ctx); err != nil {
			t.Fatal(err)
		}
	})
}

func historicalPhoneRetirementOriginalClaim(t *testing.T, f historicalPhoneRetirementNativeFixture) claimRequest {
	t.Helper()
	var safe []byte
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT safe_fields FROM identity.request_key_mappings WHERE command_id=$1`, f.key).Scan(&safe); err != nil {
		t.Fatal("read retained original scope metadata", err)
	}
	// The native arbiter accepts frozen private canonical inputs. Use only the
	// retained fixture's intent and scope, without another actor, grant or target.
	return claimRequest{commandID: f.original, tenant: f.scope.TenantID, purpose: phoneResetRequestOutputPurpose,
		canonical: bytes.Clone(f.owner.expected.IntentDigest[:]), safeFields: safe}
}

func beginHistoricalPhoneRetirementContention(t *testing.T, f historicalPhoneRetirementNativeFixture) pgx.Tx {
	t.Helper()
	tx, err := f.pool.Raw().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rollbackPreparation(tx) })
	return tx
}

func assertHistoricalPhoneRetirementBlocker(t *testing.T, f historicalPhoneRetirementNativeFixture, waiting, holder uint32) {
	t.Helper()
	var exact bool
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT $1::integer=ANY(pg_catalog.pg_blocking_pids($2::integer))`, int32(holder), int32(waiting)).Scan(&exact); err != nil || !exact {
		t.Fatal("native contender did not block on the exact winning transaction", err)
	}
}
