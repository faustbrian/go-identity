//go:build integration

package mfapostgres

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// Storage oracle only: the existing fixture requires the exact task-owned
// loopback identity_test DSN/data directory and creates a disposable database.
// Synthetic users, command rows and private approval records authenticate nobody.
// Committing a row here is not approval capture, reset completion or Work proof.
func TestAdminMFAResetApprovalStoragePostgres(t *testing.T) {
	ctx, pool, _ := newOAuthSigninFactorStore(t)
	begin := func() pgx.Tx {
		t.Helper()
		tx, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = tx.Rollback(context.Background()) })
		if _, err := tx.Exec(ctx, `SET LOCAL statement_timeout='8s'; SET LOCAL lock_timeout='6s'`); err != nil {
			t.Fatal(err)
		}
		return tx
	}
	store := func(tx pgx.Tx) adminMFAResetApprovalStore {
		return adminMFAResetApprovalStore{sql: totpAttemptSQL{
			query: func(c context.Context, sql string, args []any, dest ...any) error {
				return tx.QueryRow(c, sql, args...).Scan(dest...)
			},
			exec: func(c context.Context, sql string, args ...any) (int64, error) {
				tag, err := tx.Exec(c, sql, args...)
				return tag.RowsAffected(), err
			},
		}}
	}

	// This optional owner creates only its new empty table/constraints/trigger.
	// The existing fixture installs account/preparation history through version
	// 14 plus MFA authority schema. Version 15 is local to this disposable DB.
	step, err := newAdminMFAResetApprovalMigration(15)
	if err != nil {
		t.Fatal(err)
	}
	schema := begin()
	if _, err := schema.Exec(ctx, step.UpSQL()); err != nil {
		t.Fatal("apply actual optional approval schema", err)
	}
	if err := schema.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version)
VALUES('tenant-a','reset-target','active',1),('tenant-a','reset-administrator','active',1),('tenant-a','reset-approver','active',1)`); err != nil {
		t.Fatal(err)
	}

	original := resetApprovalOriginalFixture(t)
	spec := original.intent.Spec()
	spec.TenantID, spec.UserID, spec.AdministratorID, spec.ApproverID = "tenant-a", "reset-target", "reset-administrator", "reset-approver"
	original.intent, err = mfa.NewAdminMFAResetIntent(spec)
	if err != nil {
		t.Fatal(err)
	}
	var databaseNow time.Time
	if err := pool.Raw().QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&databaseNow); err != nil {
		t.Fatal(err)
	}
	original.capturedAt, original.validUntil = databaseNow.Add(-time.Second), databaseNow.Add(2*time.Minute)
	args, err := original.args()
	if err != nil {
		t.Fatal(err)
	}
	wantDigest, err := original.digest()
	if err != nil {
		t.Fatal(err)
	}

	// Bytea command IDs and fingerprints use actual native driver arguments;
	// only pending storage rows are seeded, never fabricated committed receipts.
	seedCommand := func() identity.CommandBinding {
		t.Helper()
		id, err := identity.NewCommandID()
		if err != nil {
			t.Fatal(err)
		}
		raw, err := base64.RawURLEncoding.Strict().DecodeString(string(id))
		if err != nil {
			t.Fatal(err)
		}
		digest := sha256.Sum256(raw)
		pending := begin()
		if _, err := pending.Exec(ctx, `INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
VALUES($1,'tenant-a','identity.admin.mfa-reset',$2,1,$3)`, raw, digest[:], []byte{1}); err != nil {
			t.Fatal("seed actual pending command claim", err)
		}
		if _, err := pending.Exec(ctx, `INSERT INTO identity.commands(command_id,tenant_id,purpose) VALUES($1,'tenant-a','identity.admin.mfa-reset')`, raw); err != nil {
			t.Fatal("seed actual pending command storage", err)
		}
		if err := pending.Commit(ctx); err != nil {
			t.Fatal(err)
		}
		binding := resetApprovalCommandFixture(original)
		binding.CommandID = id
		return binding
	}
	first, competing := seedCommand(), seedCommand()
	assertRetained := func(reserved identity.CommandID) {
		t.Helper()
		var actual []byte
		var capturedAt, cutoff time.Time
		var digest []byte
		if err := pool.Raw().QueryRow(ctx, `SELECT reserved_command_id,captured_at,valid_until,intent_digest
FROM identity_mfa.admin_reset_approvals WHERE tenant_id=$1 AND approval_id=$2`, args[0], args[1]).Scan(&actual, &capturedAt, &cutoff, &digest); err != nil {
			t.Fatal(err)
		}
		var command identity.CommandID
		if actual != nil {
			command = identity.CommandID(base64.RawURLEncoding.EncodeToString(actual))
		}
		if command != reserved || !capturedAt.Equal(original.capturedAt) || !cutoff.Equal(original.validUntil) || string(digest) != string(wantDigest[:]) {
			t.Fatal("retained original cutoff, digest or command changed")
		}
	}

	retained := begin()
	if err := retainAdminMFAResetApproval(ctx, store(retained), original); err != nil {
		t.Fatal("retain exact original storage", err)
	}
	if err := retained.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	repeated := begin()
	if err := retainAdminMFAResetApproval(ctx, store(repeated), original); err != nil {
		t.Fatal("repeat exact original storage", err)
	}
	if err := repeated.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	assertRetained("")
	readable := begin()
	observed, err := observeOriginalAdminMFAResetApproval(ctx, store(readable), original.reference, original.intent)
	if err != nil || observed.reference != original.reference || observed.intent != original.intent ||
		observed.policyID != original.policyID || observed.policyVersion != original.policyVersion ||
		observed.authorityNamespace != original.authorityNamespace || observed.approverUserVersion != original.approverUserVersion ||
		observed.approverAuthorityVersion != original.approverAuthorityVersion ||
		!observed.capturedAt.Equal(original.capturedAt) || !observed.validUntil.Equal(original.validUntil) {
		t.Fatal("opaque reference did not resolve exact retained epoch and original cutoff", err)
	}
	altered := original.intent.Spec()
	altered.Reason = "different reviewed reason"
	alteredIntent, err := mfa.NewAdminMFAResetIntent(altered)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := observeOriginalAdminMFAResetApproval(ctx, store(readable), original.reference, alteredIntent); !errors.Is(err, identity.ForbiddenError{}) {
		t.Fatal("opaque reference selected another intent", err)
	}
	if err := readable.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	changed := original
	changed.validUntil = changed.validUntil.Add(time.Second)
	renew := begin()
	if err := retainAdminMFAResetApproval(ctx, store(renew), changed); !errors.Is(err, identity.ForbiddenError{}) {
		t.Fatalf("changed cutoff renewed original: %v", err)
	}
	if err := renew.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	assertRetained("")

	rolledBack := begin()
	if err := reserveOriginalAdminMFAResetApproval(ctx, store(rolledBack), original, first); err != nil {
		t.Fatal("stage first command reservation", err)
	}
	assertRetained("") // Outside observer cannot see a provisional reservation.
	if err := rolledBack.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	assertRetained("")

	backendPID := func(tx pgx.Tx) int32 {
		t.Helper()
		var pid int32
		if err := tx.QueryRow(ctx, `SELECT pg_backend_pid()`).Scan(&pid); err != nil {
			t.Fatal(err)
		}
		return pid
	}
	// Real database lock observation establishes ordering. The ticker merely
	// bounds observer traffic; elapsed sleep never substitutes for the barrier.
	waitForLock := func(waiterPID, blockerPID int32, until time.Time) {
		t.Helper()
		deadline, stop := context.WithTimeout(ctx, 5*time.Second)
		defer stop()
		tick := time.NewTicker(10 * time.Millisecond)
		defer tick.Stop()
		for {
			var blocked bool
			var now time.Time
			if err := pool.Raw().QueryRow(deadline, `SELECT $2::integer=ANY(pg_blocking_pids($1::integer)),clock_timestamp()`, waiterPID, blockerPID).Scan(&blocked, &now); err != nil {
				t.Fatal("observe actual approval row lock", err)
			}
			if blocked && (until.IsZero() || !now.Before(until)) {
				return
			}
			select {
			case <-deadline.Done():
				t.Fatal("approval waiter did not reach required real lock/cutoff barrier", deadline.Err())
			case <-tick.C:
			}
		}
	}

	// Competing command actually waits behind the first command's provisional
	// reservation, then must reject after that original reservation commits.
	winner := begin()
	if err := reserveOriginalAdminMFAResetApproval(ctx, store(winner), original, first); err != nil {
		t.Fatal(err)
	}
	loser := begin()
	winnerPID, loserPID := backendPID(winner), backendPID(loser)
	competingResult := make(chan error, 1)
	go func() {
		competingResult <- reserveOriginalAdminMFAResetApproval(ctx, store(loser), original, competing)
	}()
	waitForLock(loserPID, winnerPID, time.Time{})
	if err := winner.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-competingResult:
		if !errors.Is(err, identity.ForbiddenError{}) {
			t.Fatalf("distinct waiting command reused reservation: %v", err)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	if err := loser.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	assertRetained(first.CommandID)
	exactRetry := begin()
	if err := reserveOriginalAdminMFAResetApproval(ctx, store(exactRetry), original, first); err != nil {
		t.Fatal("exact committed reservation retry", err)
	}
	if err := exactRetry.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	assertRetained(first.CommandID)

	// Exercise actual immutable-record trigger constraints, not just Go input
	// validation. Each rejected statement has its own transaction/rollback.
	for name, statement := range map[string]string{
		"cutoff":      `UPDATE identity_mfa.admin_reset_approvals SET valid_until=valid_until+interval '1 second' WHERE tenant_id=$1 AND approval_id=$2`,
		"reservation": `UPDATE identity_mfa.admin_reset_approvals SET reserved_command_id=NULL WHERE tenant_id=$1 AND approval_id=$2`,
	} {
		t.Run(name, func(t *testing.T) {
			tx := begin()
			_, err := tx.Exec(ctx, statement, args[0], args[1])
			var constraint *pgconn.PgError
			if !errors.As(err, &constraint) || constraint.Code != "23514" {
				t.Fatalf("immutable original/reservation constraint did not reject mutation: %v", err)
			}
			if err := tx.Rollback(ctx); err != nil {
				t.Fatal(err)
			}
		})
	}
	assertRetained(first.CommandID)

	// A second independent storage original expires while its row is locked.
	// Hold the row until a real pg_blocking_pids barrier AND primary DB cutoff;
	// only then release it. No arbitrary sleep determines acceptance ordering.
	expiring := original
	id, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	expiring.reference, err = mfa.ParseAdminMFAResetApprovalReference(string(id))
	if err != nil {
		t.Fatal(err)
	}
	if err := pool.Raw().QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&databaseNow); err != nil {
		t.Fatal(err)
	}
	expiring.capturedAt, expiring.validUntil = databaseNow.Add(-time.Second), databaseNow.Add(2*time.Second)
	capture := begin()
	if err := retainAdminMFAResetApproval(ctx, store(capture), expiring); err != nil {
		t.Fatal(err)
	}
	if err := capture.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	blocker := begin()
	if _, err := lockOriginalAdminMFAResetApproval(ctx, store(blocker), expiring); err != nil {
		t.Fatal(err)
	}
	waiter := begin()
	blockerPID, waiterPID := backendPID(blocker), backendPID(waiter)
	expiredResult := make(chan error, 1)
	go func() { expiredResult <- reserveOriginalAdminMFAResetApproval(ctx, store(waiter), expiring, competing) }()
	waitForLock(waiterPID, blockerPID, expiring.validUntil)
	if err := blocker.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-expiredResult:
		if !errors.Is(err, identity.ForbiddenError{}) {
			t.Fatalf("approval that expired during real lock wait was reserved: %v", err)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	if err := waiter.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	expiryArgs, err := expiring.args()
	if err != nil {
		t.Fatal(err)
	}
	var reserved []byte
	if err := pool.Raw().QueryRow(ctx, `SELECT reserved_command_id FROM identity_mfa.admin_reset_approvals WHERE tenant_id=$1 AND approval_id=$2`, expiryArgs[0], expiryArgs[1]).Scan(&reserved); err != nil || reserved != nil {
		t.Fatal("expired approval acquired a reservation", err)
	}
}
