//go:build integration

package postgres

import (
	"bytes"
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/jackc/pgx/v5"
)

func TestSSORecoverySessionUseMigrationPreservesPopulatedStorage(t *testing.T) {
	ctx, pool, _ := anonymousSessionDatabase(t)
	installSSORecoveryStorage(t, ctx, pool)
	c := Config{Schema: "session_store", MaximumDuration: time.Second}
	s := ssoRecoveryStorageFixture(t)
	original := ssoRecoveryStorageRecord(t, s)
	tx, err := pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	if err := InsertSSORecoverySession(ctx, preAuthTestTx{tx}, c, original); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	const filesSQL = `SELECT string_agg(c.oid::text||':'||c.relfilenode::text,',' ORDER BY c.oid)
 FROM pg_class c WHERE c.oid='session_store.sso_recovery_sessions'::regclass
 OR c.oid IN (SELECT indexrelid FROM pg_index WHERE indrelid='session_store.sso_recovery_sessions'::regclass)`
	var beforeFiles string
	var before []byte
	if err := pool.Raw().QueryRow(ctx, filesSQL).Scan(&beforeFiles); err != nil {
		t.Fatal(err)
	}
	if err := pool.Raw().QueryRow(ctx, `SELECT record FROM session_store.sso_recovery_sessions WHERE tenant_id=$1 AND session_id=$2`, string(s.TenantID), string(s.SessionID)).Scan(&before); err != nil {
		t.Fatal(err)
	}
	history, err := (SSORecoverySessionUseMigrationSource{Schema: c.Schema, Version: 26}).Load(ctx)
	if err != nil || len(history) != 1 {
		t.Fatal("one caller-version marker migration required", err)
	}
	if history[0].TransactionMode() != migrations.TransactionModeDefault {
		t.Fatal("marker install must run transactionally")
	}
	migrationConn, err := pool.Raw().Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer migrationConn.Release()
	var beforeTimeout string
	if err := migrationConn.QueryRow(ctx, `SHOW lock_timeout`).Scan(&beforeTimeout); err != nil {
		t.Fatal(err)
	}
	tx, err = migrationConn.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, history[0].UpSQL()); err != nil {
		t.Fatal("install marker on populated storage", err)
	}
	var localTimeout, afterFiles string
	if err := tx.QueryRow(ctx, `SHOW lock_timeout`).Scan(&localTimeout); err != nil || localTimeout != "5s" {
		t.Fatal("migration DDL lock wait was not transaction-bounded", localTimeout, err)
	}
	if err := tx.QueryRow(ctx, filesSQL).Scan(&afterFiles); err != nil || afterFiles != beforeFiles {
		t.Fatal("marker install rewrote populated table or indexes", beforeFiles, afterFiles, err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	var afterTimeout string
	if err := migrationConn.QueryRow(ctx, `SHOW lock_timeout`).Scan(&afterTimeout); err != nil || afterTimeout != beforeTimeout {
		t.Fatal("SET LOCAL leaked beyond migration transaction", beforeTimeout, afterTimeout, err)
	}
	if err := pool.Raw().QueryRow(ctx, filesSQL).Scan(&afterFiles); err != nil || afterFiles != beforeFiles {
		t.Fatal("committed install changed table/index files", err)
	}
	var columns, unvalidated, unused bool
	if err := pool.Raw().QueryRow(ctx, `SELECT count(*)=2 AND bool_and(atttypid='text'::regtype AND attcollation='"C"'::regcollation AND NOT attnotnull AND NOT atthasdef)
 FROM pg_attribute WHERE attrelid='session_store.sso_recovery_sessions'::regclass AND attname IN ('used_at','use_command_id') AND NOT attisdropped`).Scan(&columns); err != nil || !columns {
		t.Fatal("marker expansion requires nullable plain C-collated text without defaults", err)
	}
	if err := pool.Raw().QueryRow(ctx, `SELECT NOT convalidated FROM pg_constraint WHERE conrelid='session_store.sso_recovery_sessions'::regclass AND conname='sso_recovery_sessions_use_pair'`).Scan(&unvalidated); err != nil || !unvalidated {
		t.Fatal("marker constraint installation validated historical rows", err)
	}
	var after []byte
	if err := pool.Raw().QueryRow(ctx, `SELECT record,used_at IS NULL AND use_command_id IS NULL FROM session_store.sso_recovery_sessions WHERE tenant_id=$1 AND session_id=$2`, string(s.TenantID), string(s.SessionID)).Scan(&after, &unused); err != nil || !unused || !bytes.Equal(before, after) {
		t.Fatal("populated install changed original bytes or availability", err)
	}
	loaded, err := ReadSSORecoverySession(ctx, pool.Raw(), c, s.TenantID, s.SessionID)
	if err != nil {
		t.Fatal(err)
	}
	assertSSORecoveryStorageProjection(t, loaded, s)
	command := ssoRecoveryUseCommand(t)
	for _, malformed := range []struct {
		name        string
		at, command any
	}{
		{"unpaired-time", s.IssuedAt.UTC().Format(storedTimeLayout), nil},
		{"unpaired-command", nil, string(command)},
		{"short-precision", "2026-11-28T11:00:00.123456Z", string(command)},
		{"non-UTC", "2026-11-28T12:00:00.123456789+01:00", string(command)},
		{"infinite", "infinity", string(command)},
		{"invalid-date", "2026-11-32T11:00:00.123456789Z", string(command)},
		{"invalid-command", s.IssuedAt.UTC().Format(storedTimeLayout), "bad"},
	} {
		t.Run(malformed.name, func(t *testing.T) {
			tx, err := pool.Raw().Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback(ctx)
			_, writeErr := tx.Exec(ctx, `UPDATE session_store.sso_recovery_sessions SET used_at=$3,use_command_id=$4 WHERE tenant_id=$1 AND session_id=$2`, string(s.TenantID), string(s.SessionID), malformed.at, malformed.command)
			if writeErr == nil {
				t.Fatal("NOT VALID marker constraint admitted a malformed new write")
			}
			if err := tx.Rollback(ctx); err != nil {
				t.Fatal(err)
			}
		})
	}
	tx, err = pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	usedAt := s.IssuedAt.Add(time.Nanosecond)
	if _, err := tx.Exec(ctx, `UPDATE session_store.sso_recovery_sessions SET used_at=$3,use_command_id=$4 WHERE tenant_id=$1 AND session_id=$2`, string(s.TenantID), string(s.SessionID), usedAt.UTC().Format(storedTimeLayout), string(command)); err != nil {
		t.Fatal("valid exact-nanosecond marker rejected", err)
	}
	retained, err := CheckSSORecoverySessionUse(ctx, tx, c, original, command)
	if err != nil || !retained.Equal(usedAt) {
		t.Fatal("marker expansion rounded original use time", err)
	}
	if err := tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	if err := pool.Raw().QueryRow(ctx, `SELECT used_at IS NULL AND use_command_id IS NULL,record FROM session_store.sso_recovery_sessions WHERE tenant_id=$1 AND session_id=$2`, string(s.TenantID), string(s.SessionID)).Scan(&unused, &after); err != nil || !unused || !bytes.Equal(before, after) {
		t.Fatal("migration qualification left changed original state", err)
	}
}

type ssoRecoveryUseTestWork struct{ preAuthTestTx }

func (w ssoRecoveryUseTestWork) DatabaseTime(ctx context.Context) (time.Time, error) {
	var now time.Time
	err := w.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now)
	return now.UTC(), err
}

type ssoRecoveryUseObservedWork struct {
	ssoRecoveryUseTestWork
	queryStarted chan struct{}
	clockSampled chan struct{}
	once         sync.Once
}

func (w *ssoRecoveryUseObservedWork) Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error) {
	w.once.Do(func() { close(w.queryStarted) })
	return w.Tx.Query(ctx, sql, args...)
}

func (w *ssoRecoveryUseObservedWork) DatabaseTime(ctx context.Context) (time.Time, error) {
	select {
	case w.clockSampled <- struct{}{}:
	default:
	}
	return w.ssoRecoveryUseTestWork.DatabaseTime(ctx)
}

func ssoRecoveryUseCommand(t *testing.T) identity.CommandID {
	t.Helper()
	id, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func TestSSORecoverySessionPostgresUse(t *testing.T) {
	ctx, pool, _ := anonymousSessionDatabase(t)
	c := Config{Schema: "session_store", MaximumDuration: time.Second}
	installSSORecoveryStorage(t, ctx, pool)
	history, err := (SSORecoverySessionUseMigrationSource{Schema: c.Schema, Version: 26}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range history {
		if _, err := pool.Raw().Exec(ctx, step.UpSQL()); err != nil {
			t.Fatal("install opt-in use marker", err)
		}
	}
	var now time.Time
	if err := pool.Raw().QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		t.Fatal(err)
	}
	insert := func(t *testing.T, delta time.Duration) (session.SSORecoverySession, session.SSORecoverySessionSpec) {
		t.Helper()
		s := ssoRecoveryStorageFixture(t)
		// Keep original sub-microsecond precision independent of PostgreSQL's
		// clock precision; the store must not round the original evidence.
		s.IssuedAt = now.UTC().Add(-time.Minute + delta + 123*time.Nanosecond)
		s.ExpiresAt = s.IssuedAt.Add(2 * time.Minute)
		s.PreAuthExpiresAt = s.IssuedAt.Add(3 * time.Minute)
		s.CapabilityExpiresAt = s.IssuedAt.Add(4 * time.Minute)
		record := ssoRecoveryStorageRecord(t, s)
		tx, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback(ctx)
		if err := InsertSSORecoverySession(ctx, preAuthTestTx{tx}, c, record); err != nil {
			t.Fatal(err)
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
		return record, s
	}
	assertUnused := func(t *testing.T, s session.SSORecoverySessionSpec) {
		t.Helper()
		var unused bool
		if err := pool.Raw().QueryRow(ctx, `SELECT used_at IS NULL AND use_command_id IS NULL FROM session_store.sso_recovery_sessions WHERE tenant_id=$1 AND session_id=$2`, string(s.TenantID), string(s.SessionID)).Scan(&unused); err != nil || !unused {
			t.Fatal("failed use changed original availability", err)
		}
	}
	var forbidden identity.ForbiddenError
	t.Run("rollback retains use and original evidence", func(t *testing.T) {
		record, s := insert(t, 0)
		command := ssoRecoveryUseCommand(t)
		tx, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback(ctx)
		if err := UseSSORecoverySession(ctx, ssoRecoveryUseTestWork{preAuthTestTx{tx}}, c, record, command); err != nil {
			t.Fatal("stage exact session use", err)
		}
		usedAt, err := CheckSSORecoverySessionUse(ctx, tx, c, record, command)
		if err != nil || usedAt.Before(s.IssuedAt) || !usedAt.Before(s.ExpiresAt) {
			t.Fatal("missing exact provisional command marker", err)
		}
		if _, err := CheckSSORecoverySessionUse(ctx, tx, c, record, ssoRecoveryUseCommand(t)); !errors.As(err, &forbidden) {
			t.Fatal("foreign command claimed provisional use", err)
		}
		if err := tx.Rollback(ctx); err != nil {
			t.Fatal(err)
		}
		assertUnused(t, s)
		if _, err := CheckSSORecoverySessionUse(ctx, pool.Raw(), c, record, command); !errors.As(err, &forbidden) {
			t.Fatal("rolled-back use became durable", err)
		}
		tx, err = pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback(ctx)
		if err := UseSSORecoverySession(ctx, ssoRecoveryUseTestWork{preAuthTestTx{tx}}, c, record, command); err != nil {
			t.Fatal("rolled-back original was not reusable", err)
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
		committedAt, err := CheckSSORecoverySessionUse(ctx, pool.Raw(), c, record, command)
		if err != nil || committedAt.IsZero() {
			t.Fatal("exact durable use missing", err)
		}
		original, err := ReadSSORecoverySession(ctx, pool.Raw(), c, s.TenantID, s.SessionID)
		if err != nil {
			t.Fatal("consumption hid historical original", err)
		}
		assertSSORecoveryStorageProjection(t, original, s)
		for _, repeated := range []identity.CommandID{command, ssoRecoveryUseCommand(t)} {
			tx, err := pool.Raw().Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if err := UseSSORecoverySession(ctx, ssoRecoveryUseTestWork{preAuthTestTx{tx}}, c, record, repeated); !errors.As(err, &forbidden) {
				_ = tx.Rollback(ctx)
				t.Fatal("used original admitted another mutation", err)
			}
			_ = tx.Rollback(ctx)
		}
	})
	t.Run("expired future and unequal expected records have no effects", func(t *testing.T) {
		for _, test := range []string{"expired", "future", "tenant", "session", "organization", "recipient", "policy", "origin", "audience", "digest", "expiry", "csrf"} {
			t.Run(test, func(t *testing.T) {
				delta := time.Duration(0)
				if test == "expired" {
					delta = -10 * time.Minute
				}
				if test == "future" {
					delta = 10 * time.Minute
				}
				record, s := insert(t, delta)
				changed := s
				switch test {
				case "tenant":
					changed.TenantID = "foreign-tenant"
				case "session":
					changed.SessionID = ssoRecoveryUseCommand(t)
				case "organization":
					changed.OrganizationID = "foreign-organization"
				case "recipient":
					changed.RecipientID = "foreign-recipient"
				case "policy":
					changed.PolicyVersion--
				case "origin":
					changed.Origin = "https://foreign.example.test"
				case "audience":
					changed.Audience = "foreign-audience"
				case "digest":
					changed.Lookup.Sum[0] ^= 1
				case "expiry":
					changed.ExpiresAt = changed.ExpiresAt.Add(time.Nanosecond)
				case "csrf":
					csrf, _ := changed.CSRF.Bindings()
					csrf.Digest[0] ^= 1
					changed.CSRF, err = session.NewCSRFState(csrf)
					if err != nil {
						t.Fatal(err)
					}
				}
				if test == "tenant" || test == "session" {
					changed = ssoRecoveryStorageCSRF(t, changed)
				}
				if test != "expired" && test != "future" {
					record = ssoRecoveryStorageRecord(t, changed)
				}
				tx, err := pool.Raw().Begin(ctx)
				if err != nil {
					t.Fatal(err)
				}
				defer tx.Rollback(ctx)
				if err := UseSSORecoverySession(ctx, ssoRecoveryUseTestWork{preAuthTestTx{tx}}, c, record, ssoRecoveryUseCommand(t)); !errors.As(err, &forbidden) {
					t.Fatal("stale or foreign original admitted use", err)
				}
				if err := tx.Commit(ctx); err != nil {
					t.Fatal(err)
				}
				assertUnused(t, s)
			})
		}
	})
	t.Run("physical corruption and cancellation have no effects", func(t *testing.T) {
		record, s := insert(t, 0)
		tx, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback(ctx)
		if _, err := tx.Exec(ctx, `UPDATE session_store.sso_recovery_sessions SET recipient_id='changed-recipient' WHERE tenant_id=$1 AND session_id=$2`, string(s.TenantID), string(s.SessionID)); err != nil {
			t.Fatal(err)
		}
		var unavailable identity.UnavailableError
		if err := UseSSORecoverySession(ctx, ssoRecoveryUseTestWork{preAuthTestTx{tx}}, c, record, ssoRecoveryUseCommand(t)); !errors.As(err, &unavailable) {
			t.Fatal("physical mismatch accepted", err)
		}
		if err := tx.Rollback(ctx); err != nil {
			t.Fatal(err)
		}
		tx, err = pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback(ctx)
		cancelled, cancel := context.WithCancel(ctx)
		cancel()
		if err := UseSSORecoverySession(cancelled, ssoRecoveryUseTestWork{preAuthTestTx{tx}}, c, record, ssoRecoveryUseCommand(t)); !errors.Is(err, context.Canceled) {
			t.Fatal("cancellation lost", err)
		}
		_ = tx.Rollback(ctx)
		assertUnused(t, s)
	})
	t.Run("concurrent commands have exactly one winner", func(t *testing.T) {
		record, _ := insert(t, 0)
		commands := [2]identity.CommandID{ssoRecoveryUseCommand(t), ssoRecoveryUseCommand(t)}
		var results [2]error
		var workers sync.WaitGroup
		start := make(chan struct{})
		for i := range commands {
			workers.Add(1)
			go func(i int) {
				defer workers.Done()
				tx, err := pool.Raw().Begin(ctx)
				if err != nil {
					results[i] = err
					return
				}
				defer tx.Rollback(ctx)
				<-start
				err = UseSSORecoverySession(ctx, ssoRecoveryUseTestWork{preAuthTestTx{tx}}, c, record, commands[i])
				if err == nil {
					err = tx.Commit(ctx)
				}
				results[i] = err
			}(i)
		}
		close(start)
		workers.Wait()
		winners := 0
		for i, err := range results {
			if err == nil {
				winners++
				if _, err := CheckSSORecoverySessionUse(ctx, pool.Raw(), c, record, commands[i]); err != nil {
					t.Fatal("winner marker missing", err)
				}
			} else if !errors.As(err, &forbidden) {
				t.Fatal("loser was not classified as denied", err)
			}
		}
		if winners != 1 {
			t.Fatal("original recovery session did not have exactly one winner")
		}
	})
	t.Run("expiry is checked after waiting for the original lock", func(t *testing.T) {
		var fresh time.Time
		if err := pool.Raw().QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&fresh); err != nil {
			t.Fatal(err)
		}
		s := ssoRecoveryStorageFixture(t)
		s.IssuedAt = fresh.UTC().Add(-time.Minute)
		s.ExpiresAt = fresh.UTC().Add(250 * time.Millisecond)
		s.PreAuthExpiresAt = fresh.UTC().Add(time.Minute)
		s.CapabilityExpiresAt = fresh.UTC().Add(2 * time.Minute)
		record := ssoRecoveryStorageRecord(t, s)
		seed, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer seed.Rollback(ctx)
		if err := InsertSSORecoverySession(ctx, preAuthTestTx{seed}, c, record); err != nil {
			t.Fatal(err)
		}
		if err := seed.Commit(ctx); err != nil {
			t.Fatal(err)
		}
		owner, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer owner.Rollback(ctx)
		if _, err := owner.Exec(ctx, `SELECT session_id FROM session_store.sso_recovery_sessions WHERE tenant_id=$1 AND session_id=$2 FOR UPDATE`, string(s.TenantID), string(s.SessionID)); err != nil {
			t.Fatal(err)
		}
		waiter, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer waiter.Rollback(ctx)
		observed := &ssoRecoveryUseObservedWork{
			ssoRecoveryUseTestWork: ssoRecoveryUseTestWork{preAuthTestTx{waiter}},
			queryStarted:           make(chan struct{}), clockSampled: make(chan struct{}, 1),
		}
		result := make(chan error, 1)
		command := ssoRecoveryUseCommand(t)
		go func() { result <- UseSSORecoverySession(ctx, observed, c, record, command) }()
		select {
		case <-observed.queryStarted:
		case err := <-result:
			t.Fatal("use returned before acquiring original row lock", err)
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
		var earlyClock bool
		select {
		case <-observed.clockSampled:
			earlyClock = true
		default:
		}
		// Let the original exclusive expiry pass while the same row is locked.
		// Only this disposable test transaction sleeps, for less than one second.
		_, sleepErr := owner.Exec(ctx, `SELECT pg_sleep(GREATEST(0,extract(epoch FROM ($1::timestamptz-clock_timestamp())))+0.02)`, s.ExpiresAt)
		rollbackErr := owner.Rollback(ctx)
		useErr := <-result
		if sleepErr != nil || rollbackErr != nil {
			t.Fatal("release original lock after expiry", sleepErr, rollbackErr)
		}
		if earlyClock {
			t.Fatal("use sampled a stale primary clock before row-lock acquisition")
		}
		if !errors.As(useErr, &forbidden) {
			t.Fatal("waiting for lock renewed original expiry", useErr)
		}
		if err := waiter.Commit(ctx); err != nil {
			t.Fatal(err)
		}
		assertUnused(t, s)
	})
	t.Run("expired historical exact-command use stays readable", func(t *testing.T) {
		record, s := insert(t, -10*time.Minute)
		command := ssoRecoveryUseCommand(t)
		usedAt := s.IssuedAt.Add(time.Nanosecond)
		if _, err := pool.Raw().Exec(ctx, `UPDATE session_store.sso_recovery_sessions SET used_at=$3,use_command_id=$4 WHERE tenant_id=$1 AND session_id=$2`, string(s.TenantID), string(s.SessionID), usedAt.UTC().Format(storedTimeLayout), string(command)); err != nil {
			t.Fatal(err)
		}
		retained, err := CheckSSORecoverySessionUse(ctx, pool.Raw(), c, record, command)
		if err != nil || !retained.Equal(usedAt) {
			t.Fatal("historical use was rounded, renewed or hidden after expiry", err)
		}
		if _, err := CheckSSORecoverySessionUse(ctx, pool.Raw(), c, record, ssoRecoveryUseCommand(t)); !errors.As(err, &forbidden) {
			t.Fatal("another command claimed expired historical use", err)
		}
		if _, err := pool.Raw().Exec(ctx, `UPDATE session_store.sso_recovery_sessions SET used_at=$3 WHERE tenant_id=$1 AND session_id=$2`, string(s.TenantID), string(s.SessionID), s.ExpiresAt.UTC().Format(storedTimeLayout)); err != nil {
			t.Fatal(err)
		}
		var unavailable identity.UnavailableError
		if _, err := CheckSSORecoverySessionUse(ctx, pool.Raw(), c, record, command); !errors.As(err, &unavailable) {
			t.Fatal("impossible retained use at exclusive expiry was accepted", err)
		}
	})
}
