//go:build integration

package reference_test

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/reference"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// TestReferencePostgresUserAnonymizationCompositionAbsence proves the
// never-composed absence owner on a real migrated and initialized graph: the
// startup record, the storage probes, the off-database rule and the lock
// that keeps a concurrent composition from racing a proof.
func TestReferencePostgresUserAnonymizationCompositionAbsence(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, mfaEnrollment: true, passwordMFA: true, passkey: true, passkeyTOTP: true, passkeySessionHTTP: true,
		userAnonymization: true, anonymizeCompositionAbsence: true,
	}, true)
}

// TestReferencePostgresLifecycleCompositionWithoutAnonymization proves that a
// graph which does not select user anonymization still records every
// lifecycle consumer it composes, so a later anonymizing graph on the same
// database can never take them for never composed.
func TestReferencePostgresLifecycleCompositionWithoutAnonymization(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, mfaEnrollment: true, passwordMFA: true, passkey: true, passkeyTOTP: true, passkeySessionHTTP: true,
		compositionLedgerWithoutAnonymization: true,
	}, true)
}

func proveReferenceCompositionLedgerWithoutAnonymization(t *testing.T, ctx context.Context, f liveStores) {
	t.Helper()
	rows, err := f.pool.Raw().Query(ctx, `SELECT consumer_id FROM identity.composed_lifecycle_consumers ORDER BY consumer_id`)
	if err != nil {
		t.Fatal("a graph without user anonymization has no composition ledger", err)
	}
	var recorded []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			t.Fatal(err)
		}
		recorded = append(recorded, id)
	}
	rows.Close()
	if rows.Err() != nil {
		t.Fatal(rows.Err())
	}
	for _, want := range []string{"identity/session", "identity/password", "identity/email", "identity/mfa", "passkey", "webauthn"} {
		if !slices.Contains(recorded, want) {
			t.Fatal("a graph without user anonymization did not record a consumer it composes", want, recorded)
		}
	}
	var composed bool
	if err := f.pool.Raw().QueryRow(ctx, `SELECT composed_at IS NOT NULL FROM identity.composition_ledger WHERE singleton`).Scan(&composed); err != nil || !composed {
		t.Fatal("the composition write did not update the ledger row", err)
	}
	t.Logf("recorded without anonymization %v", recorded)
}

func proveReferenceUserAnonymizationCompositionAbsence(t *testing.T, ctx context.Context, f liveStores, stores reference.StoreSet) {
	t.Helper()
	absence := reference.UserAnonymizationAbsenceForTest(stores)
	if absence == nil {
		t.Fatal("the composed graph exposes no absence proof")
	}
	scope := kernel.UserAnonymizeCascadeScope{TenantID: "tenant-absence", UserID: "user-absence", CascadeID: "cascade-absence", Generation: 1}
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := f.pool.Raw().Exec(ctx, sql, args...); err != nil {
			t.Fatal("composition absence fixture", sql, err)
		}
	}
	begin := func() pgx.Tx {
		t.Helper()
		tx, err := f.pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return tx
	}
	prove := func(tx pgx.Tx, consumer string, lock bool) bool {
		t.Helper()
		ok, err := absence.ProveUserAnonymizeConsumerNeverComposed(ctx, func(ctx context.Context, sql string, args []any, dest ...any) error {
			return tx.QueryRow(ctx, sql, args...).Scan(dest...)
		}, scope, consumer, lock)
		if err != nil {
			t.Fatal("absence proof failed", consumer, err)
		}
		return ok
	}
	proveNow := func(consumer string) bool {
		t.Helper()
		tx := begin()
		defer func() { _ = tx.Rollback(ctx) }()
		return prove(tx, consumer, true)
	}

	// The ledger was created before any account, and Initialize recorded
	// every consumer the graph composes.
	var predates bool
	if err := f.pool.Raw().QueryRow(ctx, `SELECT predates_users FROM identity.composition_ledger WHERE singleton`).Scan(&predates); err != nil || predates {
		t.Fatal("a fresh install's ledger claims to predate its accounts", predates, err)
	}
	rows, err := f.pool.Raw().Query(ctx, `SELECT consumer_id FROM identity.composed_lifecycle_consumers ORDER BY consumer_id`)
	if err != nil {
		t.Fatal(err)
	}
	recorded, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		t.Fatal(err)
	}
	for _, forced := range []string{"identity/session", "identity/password", "identity/otp", "identity/mfa", "webauthn", "passkey", "identity/risk", "authorization", "audit"} {
		if !slices.Contains(recorded, forced) {
			t.Fatal("Initialize did not record a composed consumer", forced, recorded)
		}
	}

	// Every consumer answers without error in one transaction; composed and
	// unknowable consumers are never proven absent.
	all := begin()
	var proven []string
	for _, consumer := range identity.UserAnonymizeConsumers() {
		if prove(all, consumer, false) {
			proven = append(proven, consumer)
		}
	}
	_ = all.Rollback(ctx)
	for _, consumer := range proven {
		if slices.Contains(recorded, consumer) || slices.Contains([]string{"identity/oauth", "identity/oauth/onetap", "oauth-server", "oauth-server/oidc"}, consumer) {
			t.Fatal("a composed or unknowable consumer was proven absent", consumer)
		}
	}
	t.Logf("recorded %v; proven never composed %v", recorded, proven)

	// (a) Never composed, storage empty: absent.
	const target = "scim"
	if slices.Contains(recorded, target) || !proveNow(target) {
		t.Fatal("a never-composed consumer with no storage was not proven absent")
	}
	// (b) A recorded consumer is never absent.
	if proveNow("identity/session") {
		t.Fatal("a consumer Initialize recorded was proven absent")
	}
	// (c) Never composed, but its storage holds the user's row.
	exec(`CREATE SCHEMA scim`)
	exec(`CREATE TABLE scim.users(tenant_id text NOT NULL, user_id text NOT NULL)`)
	exec(`INSERT INTO scim.users VALUES($1,$2),($1,'someone-else')`, string(scope.TenantID), string(scope.UserID))
	if proveNow(target) {
		t.Fatal("a consumer whose storage holds the user's row was proven absent")
	}
	exec(`DELETE FROM scim.users WHERE user_id=$1`, string(scope.UserID))
	if !proveNow(target) {
		t.Fatal("another user's row kept the consumer open")
	}
	exec(`DROP SCHEMA scim CASCADE`)
	// (d) Off-database storage cannot be searched, and a graph without user
	// anonymization composes such a consumer without recording it in this
	// ledger, so an off-database consumer is never proven absent: not on a
	// fresh ledger, not on one that predates the accounts.
	for _, offPG := range []string{"authorization/valkey", "identity/apikey/valkey", "identity/session/valkey", "identity/oauth/proxy"} {
		if slices.Contains(recorded, offPG) {
			continue
		}
		if proveNow(offPG) {
			t.Fatal("an off-database consumer was proven absent on a fresh ledger", offPG)
		}
		exec(`UPDATE identity.composition_ledger SET predates_users=true WHERE singleton`)
		if proveNow(offPG) {
			t.Fatal("an off-database consumer was proven absent on a ledger that predates the accounts", offPG)
		}
		exec(`UPDATE identity.composition_ledger SET predates_users=false WHERE singleton`)
	}

	// (e) A proof holding the lock makes a composition write wait for it.
	proof := begin()
	defer func() { _ = proof.Rollback(ctx) }()
	if !prove(proof, target, true) {
		t.Fatal("the locked proof did not prove the consumer absent")
	}
	blocked := begin()
	if _, err := blocked.Exec(ctx, `SET LOCAL lock_timeout='200ms'`); err != nil {
		t.Fatal(err)
	}
	var pgErr *pgconn.PgError
	if err := reference.WriteUserAnonymizationCompositionForTest(ctx, blocked, []string{target}); !errors.As(err, &pgErr) || pgErr.Code != "55P03" {
		t.Fatal("a composition write did not wait for the proof's lock", err)
	}
	_ = blocked.Rollback(ctx)
	done := make(chan error, 1)
	go func() {
		tx, err := f.pool.Raw().Begin(ctx)
		if err != nil {
			done <- err
			return
		}
		defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }()
		if _, err := tx.Exec(ctx, `SET LOCAL lock_timeout='20s'`); err != nil {
			done <- err
			return
		}
		if err := reference.WriteUserAnonymizationCompositionForTest(ctx, tx, []string{target}); err != nil {
			done <- err
			return
		}
		done <- tx.Commit(ctx)
	}()
	select {
	case err := <-done:
		t.Fatal("a composition write committed while the proof held the lock", err)
	case <-time.After(500 * time.Millisecond):
	}
	if err := proof.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatal("the composition write failed after the proof committed", err)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("the composition write did not proceed after the proof committed")
	}
	if proveNow(target) {
		t.Fatal("a consumer composed after the proof was still proven absent")
	}
	t.Logf("%s was absent, then a concurrent composition waited for the proof and closed it", target)
}
