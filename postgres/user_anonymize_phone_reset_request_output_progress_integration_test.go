//go:build integration

package postgres

import (
	"context"
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

func TestUserAnonymizePhoneResetRequestOutputProgressAtomicPredecessor(t *testing.T) {
	ctx, pool := lifecyclePositionDatabase(t)
	scope, selection := phoneResetRequestOutputProgressFixture(t, ctx, pool, 1)
	protectedOtherProgress := func() string {
		t.Helper()
		var value string
		if err := pool.Raw().QueryRow(ctx, `SELECT (to_jsonb(m)-ARRAY['phone_reset_request_output_after',
 'phone_reset_request_output_exhausted','phone_reset_request_output_updated_at'])::text
 FROM identity.user_anonymize_consumers m
 WHERE tenant_id=$1 AND cascade_id=$2 AND generation=1 AND consumer_id='identity/password'`, string(scope.TenantID), string(scope.CascadeID)).Scan(&value); err != nil {
			t.Fatal(err)
		}
		return value
	}
	changeBefore := protectedOtherProgress()
	begin := func(t *testing.T) pgx.Tx {
		t.Helper()
		tx, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = rollbackPreparation(tx) })
		return tx
	}
	lock := func(t *testing.T, tx pgx.Tx) UserAnonymizePhoneResetRequestOutputProgressWork {
		t.Helper()
		work, err := LockUserAnonymizePhoneResetRequestOutputProgress(ctx, tx, scope, selection)
		if err != nil {
			t.Fatal("lock current enrolled password progress", err)
		}
		return work
	}
	read := func(t *testing.T, work UserAnonymizePhoneResetRequestOutputProgressWork) UserAnonymizePhoneResetRequestOutputProgress {
		t.Helper()
		got, err := work.Current()
		if err != nil {
			t.Fatal("read transaction-bound progress", err)
		}
		return got
	}
	first := passwordChangeOutputProgressCommand(t, 0xd0)
	last := passwordChangeOutputProgressCommand(t, 0x68)
	if string(first) >= string(last) {
		t.Fatal("fixture must distinguish native C-collation ordering from binary ordering")
	}
	t.Run("canonical text shape rejects malformed fresh progress", func(t *testing.T) {
		for _, cursor := range []string{"AAAAAAAAAAAAAAAAAAAAAA", "AQAAAAAAAAAAAAAAAAAAAB", "not-a-command"} {
			tx := begin(t)
			_, err := tx.Exec(ctx, `UPDATE identity.user_anonymize_consumers
 SET phone_reset_request_output_after=$3,phone_reset_request_output_updated_at=clock_timestamp()
 WHERE tenant_id=$1 AND cascade_id=$2 AND consumer_id='identity/password'`, string(scope.TenantID), string(scope.CascadeID), cursor)
			pgErr, ok := errors.AsType[*pgconn.PgError](err)
			if !ok || pgErr.Code != "23514" || pgErr.ConstraintName != "identity_phone_reset_request_output_progress_shape" {
				t.Fatal("fresh progress accepted a noncanonical native text cursor", err)
			}
			if err := tx.Rollback(ctx); err != nil {
				t.Fatal(err)
			}
		}
	})
	t.Run("empty initial page requires explicit exhaustion", func(t *testing.T) {
		tx := begin(t)
		work := lock(t, tx)
		got, err := work.Advance(ctx, "", "", true)
		if err != nil || got.After != "" || !got.Exhausted || got.UpdatedAt.IsZero() {
			t.Fatal("an empty final origin inventory did not retain explicit exhaustion", err)
		}
	})
	t.Run("concurrent worker cannot pass the original admission lock", func(t *testing.T) {
		owner := begin(t)
		work := lock(t, owner)
		contender := begin(t)
		waiting, cancel := context.WithTimeout(ctx, 50*time.Millisecond)
		defer cancel()
		if _, err := LockUserAnonymizePhoneResetRequestOutputProgress(waiting, contender, scope, selection); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatal("a concurrent worker escaped serialized admitted progress", err)
		}
		if err := contender.Rollback(ctx); err != nil && !errors.Is(err, pgx.ErrTxClosed) && !contender.Conn().IsClosed() {
			t.Fatal(err)
		}
		if _, err := work.Advance(ctx, "", first, false); err != nil {
			t.Fatal("cancelled contender changed the admitted predecessor", err)
		}
	})
	t.Run("work context cannot be renewed", func(t *testing.T) {
		tx := begin(t)
		original, cancel := context.WithTimeout(ctx, time.Second)
		work, err := LockUserAnonymizePhoneResetRequestOutputProgress(original, tx, scope, selection)
		cancel()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := work.Current(); !errors.Is(err, context.Canceled) {
			t.Fatal("cancelled Work disclosed a reusable predecessor", err)
		}
		if _, err := work.Advance(ctx, "", first, false); !errors.Is(err, context.Canceled) {
			t.Fatal("a replacement context renewed expired Work", err)
		}
		var empty bool
		if err := tx.QueryRow(ctx, `SELECT phone_reset_request_output_after='' AND NOT phone_reset_request_output_exhausted
 AND phone_reset_request_output_updated_at IS NULL FROM identity.user_anonymize_consumers
 WHERE tenant_id=$1 AND cascade_id=$2 AND consumer_id='identity/password'`, string(scope.TenantID), string(scope.CascadeID)).Scan(&empty); err != nil || !empty {
			t.Fatal("cancelled Work retained progress", err)
		}
	})

	t.Run("rollback retains initial predecessor", func(t *testing.T) {
		tx := begin(t)
		work := lock(t, tx)
		if read(t, work) != (UserAnonymizePhoneResetRequestOutputProgress{}) {
			t.Fatal("new enrolled row did not begin at the initial predecessor")
		}
		got, err := work.Advance(ctx, "", first, false)
		if err != nil || got.After != first || got.Exhausted || got.Held || got.UpdatedAt.IsZero() || got.UpdatedAt.Location() != time.UTC {
			t.Fatal("first provisional page did not advance exact progress", err)
		}
		if err := tx.Rollback(ctx); err != nil {
			t.Fatal(err)
		}
		next := begin(t)
		if read(t, lock(t, next)) != (UserAnonymizePhoneResetRequestOutputProgress{}) {
			t.Fatal("rollback retained provisional page progress")
		}
	})

	t.Run("committed text predecessor survives reconstruction", func(t *testing.T) {
		tx := begin(t)
		work := lock(t, tx)
		for _, candidate := range []struct {
			expected, next identity.CommandID
			exhausted      bool
		}{
			{first, last, false}, {"", "", false}, {"", "malformed", false},
		} {
			if _, err := work.Advance(ctx, candidate.expected, candidate.next, candidate.exhausted); err == nil {
				t.Fatal("invalid or stale predecessor advanced enrolled progress")
			}
		}
		got, err := work.Advance(ctx, "", first, false)
		if err != nil || got.After != first {
			t.Fatal("rejected attempts poisoned a valid exact predecessor", err)
		}
		if _, err := work.Advance(ctx, first, last, false); err == nil {
			t.Fatal("one scoped Work advanced a second page")
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
		retry := begin(t)
		current := lock(t, retry)
		if got := read(t, current); got.After != first || got.Exhausted || got.UpdatedAt.IsZero() {
			t.Fatal("a new transaction lost the committed predecessor")
		}
		if _, err := current.Advance(ctx, "", last, false); !errors.As(err, new(identity.ConflictError)) {
			t.Fatal("an uncertain-commit retry skipped the committed predecessor", err)
		}
		if _, err := current.Advance(ctx, first, "", true); err == nil {
			t.Fatal("final exhaustion moved the text predecessor backwards")
		}
		if _, err := current.Advance(ctx, first, last, false); err != nil {
			t.Fatal("native C-collation successor was rejected by decoded binary ordering", err)
		}
		if err := retry.Commit(ctx); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("compare and swap checks the persisted predecessor", func(t *testing.T) {
		tx := begin(t)
		work := lock(t, tx)
		key, err := phoneResetRequestOutputProgressCursor(passwordChangeOutputProgressCommand(t, 0x70))
		if err != nil {
			t.Fatal(err)
		}
		// A second enlisted owner cannot turn a previously locked observation
		// into permission to overwrite a newer staged predecessor.
		if _, err := tx.Exec(ctx, `UPDATE identity.user_anonymize_consumers
 SET phone_reset_request_output_after=$3,phone_reset_request_output_updated_at=clock_timestamp()
 WHERE tenant_id=$1 AND cascade_id=$2 AND consumer_id='identity/password'`, string(scope.TenantID), string(scope.CascadeID), key); err != nil {
			t.Fatal(err)
		}
		if _, err := work.Advance(ctx, last, last, true); !errors.As(err, new(identity.ConflictError)) {
			t.Fatal("an unchanged persisted predecessor was not required by the CAS", err)
		}
		if err := tx.Rollback(ctx); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("exhaustion is explicit and cannot reopen", func(t *testing.T) {
		tx := begin(t)
		work := lock(t, tx)
		if _, err := work.Advance(ctx, last, last, false); err == nil {
			t.Fatal("unchanged nonfinal predecessor was accepted")
		}
		got, err := work.Advance(ctx, last, last, true)
		if err != nil || got.After != last || !got.Exhausted {
			t.Fatal("explicit zero-row final page was not persisted", err)
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
		retry := begin(t)
		current := lock(t, retry)
		if got := read(t, current); !got.Exhausted || got.After != last {
			t.Fatal("new work did not recover explicit exhaustion")
		}
		if _, err := current.Advance(ctx, last, last, true); !errors.As(err, new(identity.ConflictError)) {
			t.Fatal("exhausted row admitted another advancement", err)
		}
	})

	t.Run("frozen contract and exact admission reject without mutation", func(t *testing.T) {
		for _, change := range []func(*UserAnonymizeCascadeScope, *UserAnonymizePhoneResetRequestOutputSelection){
			func(s *UserAnonymizeCascadeScope, _ *UserAnonymizePhoneResetRequestOutputSelection) {
				s.Generation++
			},
			func(s *UserAnonymizeCascadeScope, _ *UserAnonymizePhoneResetRequestOutputSelection) {
				s.UserID = "other-user"
			},
			func(_ *UserAnonymizeCascadeScope, s *UserAnonymizePhoneResetRequestOutputSelection) {
				s.Contract.Version++
			},
			func(_ *UserAnonymizeCascadeScope, s *UserAnonymizePhoneResetRequestOutputSelection) {
				s.Contract.Fingerprint[0]++
			},
			func(_ *UserAnonymizeCascadeScope, s *UserAnonymizePhoneResetRequestOutputSelection) {
				s.RetentionPolicyVersion++
			},
		} {
			tx := begin(t)
			candidate, selected := scope, selection
			change(&candidate, &selected)
			if _, err := LockUserAnonymizePhoneResetRequestOutputProgress(ctx, tx, candidate, selected); err == nil {
				t.Fatal("stale or foreign admission obtained progress Work")
			}
			if err := tx.Rollback(ctx); err != nil {
				t.Fatal(err)
			}
		}
		tx := begin(t)
		if got := read(t, lock(t, tx)); got.After != last || !got.Exhausted {
			t.Fatal("rejected admission changed durable progress")
		}
	})

	t.Run("database guard rejects regressions and reopening", func(t *testing.T) {
		for _, mutation := range []string{
			`phone_reset_request_output_after='',phone_reset_request_output_exhausted=false,phone_reset_request_output_updated_at=NULL`,
			`phone_reset_request_output_exhausted=false,phone_reset_request_output_updated_at=clock_timestamp()`,
			`phone_reset_request_output_updated_at='infinity'::timestamptz`,
			`phone_reset_request_output_after='AAAAAAAAAAAAAAAAAAAAAA'`,
			`phone_reset_request_output_after='AQAAAAAAAAAAAAAAAAAAAB'`,
		} {
			tx := begin(t)
			_, err := tx.Exec(ctx, `UPDATE identity.user_anonymize_consumers SET `+mutation+`
 WHERE tenant_id=$1 AND cascade_id=$2 AND consumer_id='identity/password'`, string(scope.TenantID), string(scope.CascadeID))
			pgErr, ok := errors.AsType[*pgconn.PgError](err)
			if !ok || pgErr.Code != "23514" {
				t.Fatal("database accepted a regressed or reopened progress tuple", err)
			}
			if err := tx.Rollback(ctx); err != nil {
				t.Fatal(err)
			}
		}
	})

	t.Run("hold hides progress and permits no advance", func(t *testing.T) {
		if _, err := pool.Raw().Exec(ctx, `UPDATE identity.users SET legal_hold=true,legal_hold_version=2,privacy_epoch=3
 WHERE tenant_id=$1 AND user_id=$2`, string(scope.TenantID), string(scope.UserID)); err != nil {
			t.Fatal(err)
		}
		tx := begin(t)
		work := lock(t, tx)
		if got := read(t, work); got != (UserAnonymizePhoneResetRequestOutputProgress{Held: true}) {
			t.Fatal("held admission disclosed output-family progress")
		}
		if _, err := work.Advance(ctx, last, last, true); err == nil {
			t.Fatal("held Work accepted progress mutation")
		}
	})
	if protectedOtherProgress() != changeBefore {
		t.Fatal("phone request progress changed prior admissions, acknowledgements or other-family progress")
	}
}

func phoneResetRequestOutputProgressFixture(t *testing.T, ctx context.Context, pool *database.Pool, count int32) (UserAnonymizeCascadeScope, UserAnonymizePhoneResetRequestOutputSelection) {
	t.Helper()
	scope, prior := phoneResetCompletionOutputProgressFixture(t, ctx, pool, count)
	emailHistory, err := (UserAnonymizePasswordResetRequestOutputProgressMigrationSource{Version: 21, ValidationVersion: 22}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range emailHistory {
		if _, err := pool.Raw().Exec(ctx, step.UpSQL()); err != nil {
			t.Fatal("install prior email request progress", err)
		}
	}
	tx, err := pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	phoneCompletion, err := LockUserAnonymizePhoneResetCompletionOutputProgress(ctx, tx, scope, prior)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := phoneCompletion.Advance(ctx, "", passwordChangeOutputProgressCommand(t, 0x40), false); err != nil {
		t.Fatal("establish committed prior phone completion progress", err)
	}
	emailRequest, err := LockUserAnonymizePasswordResetRequestOutputProgress(ctx, tx, scope, UserAnonymizePasswordResetRequestOutputSelection(prior))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := emailRequest.Advance(ctx, "", passwordChangeOutputProgressCommand(t, 0x50), false); err != nil {
		t.Fatal("establish committed prior email request progress", err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	read := func(withNewColumns bool) string {
		t.Helper()
		query := `SELECT to_jsonb(m)::text FROM identity.user_anonymize_consumers m
 WHERE tenant_id=$1 AND cascade_id=$2 AND generation=1 AND consumer_id='identity/password'`
		if withNewColumns {
			query = `SELECT (to_jsonb(m)-ARRAY['phone_reset_request_output_after',
 'phone_reset_request_output_exhausted','phone_reset_request_output_updated_at'])::text
 FROM identity.user_anonymize_consumers m WHERE tenant_id=$1 AND cascade_id=$2 AND generation=1 AND consumer_id='identity/password'`
		}
		var value string
		if err := pool.Raw().QueryRow(ctx, query, string(scope.TenantID), string(scope.CascadeID)).Scan(&value); err != nil {
			t.Fatal(err)
		}
		return value
	}
	before := read(false)
	history, err := (UserAnonymizePhoneResetRequestOutputProgressMigrationSource{Version: 23, ValidationVersion: 24}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range history {
		if _, err := pool.Raw().Exec(ctx, step.UpSQL()); err != nil {
			t.Fatal("install additive reset-request output progress", err)
		}
	}
	if read(true) != before {
		t.Fatal("request progress rollout changed existing admissions or other-family progress")
	}
	return scope, UserAnonymizePhoneResetRequestOutputSelection(prior)
}
