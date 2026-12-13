//go:build integration

package postgres

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/jackc/pgx/v5"
)

func TestUserAnonymizeMFAOTPInputPageBorrowsNativeAdmissionAndPreservesNonOTP(t *testing.T) {
	ctx, pool, _ := anonymousSessionDatabase(t)
	installDisposedSessionRecoveryHistory(t, ctx, pool)
	const tenant, subject = "mfa-otp-page", "original-user"
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version)
 VALUES('mfa-otp-page','original-user','active',1),('mfa-otp-page','neighbor','active',1);
 INSERT INTO session_store.session_issuances(tenant_id,command_id,purpose,user_id,session_id,family_id,binding_digest,record_digest)
 SELECT 'mfa-otp-page',decode(lpad(to_hex(g),32,'0'),'hex'),'identity.session.issue',
 CASE WHEN g<4 THEN 'original-user' ELSE 'neighbor' END,'session-'||g::text,'family-'||g::text,
 sha256(convert_to('binding-'||g::text,'UTF8')),sha256(convert_to('record-'||g::text,'UTF8')) FROM generate_series(1,4) g`); err != nil {
		t.Fatal("seed retained all-purpose receipts without live session payloads", err)
	}
	cascade, err := identity.NewCascadeID()
	if err != nil {
		t.Fatal(err)
	}
	seedDisposedUpdateRecoveryAdmission(t, ctx, pool, tenant, subject, cascade)
	selection := kernel.UserAnonymizeMFAOTPInputSelection{Contract: kernel.StatusConsumerContract{Version: 1, Fingerprint: [32]byte{0x73}}, RetentionPolicyVersion: 7}
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.user_anonymize_consumers
 (tenant_id,cascade_id,generation,ordinal,consumer_id,contract_version,contract_fingerprint)
 VALUES($1,$2,1,1,'identity/mfa',1,$3)`, tenant, string(cascade), selection.Contract.Fingerprint[:]); err != nil {
		t.Fatal("freeze the actual distinct MFA consumer", err)
	}
	repository, err := NewRepository(pool, Config{Schema: "session_store", MaximumDuration: 4 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	scope := kernel.UserAnonymizeCascadeScope{TenantID: tenant, UserID: subject, CascadeID: cascade, Generation: 1}
	if err := repository.CheckUserAnonymizeMFAOTPInputStorage(ctx); err == nil {
		t.Fatal("readiness accepted missing native subject index")
	}
	begin := func() pgx.Tx {
		t.Helper()
		tx, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = tx.Rollback(context.Background()) })
		return tx
	}
	// Admission precedes even the readiness probe: a current hold returns
	// without querying unavailable session history or its absent index.
	tx := begin()
	if _, err := tx.Exec(ctx, `UPDATE identity.users SET legal_hold=true,legal_hold_version=legal_hold_version+1,privacy_epoch=privacy_epoch+1
 WHERE tenant_id=$1 AND user_id=$2`, tenant, subject); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `ALTER TABLE session_store.session_issuances RENAME TO inaccessible_receipts`); err != nil {
		t.Fatal(err)
	}
	held, err := repository.EraseUserAnonymizeMFAOTPInputPage(ctx, tx, scope, selection, UserAnonymizeMFAOTPInputPage{Limit: 2})
	if err != nil || held != (UserAnonymizeMFAOTPInputPageResult{Held: true}) {
		t.Fatal("hold did not precede all session inspection", err)
	}
	if err := tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	tx = begin()
	if got, err := repository.EraseUserAnonymizeMFAOTPInputPage(ctx, tx, scope, selection, UserAnonymizeMFAOTPInputPage{Limit: 2}); err == nil || got != (UserAnonymizeMFAOTPInputPageResult{}) {
		t.Fatal("missing subject index became a successful empty page", err)
	}
	if err := tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	applySessionCompletionFixtureMigrations(t, ctx, pool, []migrations.Source{UserAnonymizeCacheTargetMigrationSource{Schema: "session_store", Version: 190}})
	if err := repository.CheckUserAnonymizeMFAOTPInputStorage(ctx); err != nil {
		t.Fatal("readiness rejected the exact installed native subject index", err)
	}
	var before string
	if err := pool.Raw().QueryRow(ctx, `SELECT jsonb_agg(to_jsonb(s) ORDER BY session_id)::text FROM session_store.session_issuances s`).Scan(&before); err != nil {
		t.Fatal(err)
	}
	tx = begin()
	first, err := repository.EraseUserAnonymizeMFAOTPInputPage(ctx, tx, scope, selection, UserAnonymizeMFAOTPInputPage{Limit: 2})
	if err != nil || first != (UserAnonymizeMFAOTPInputPageResult{More: true, Examined: 2, NextSessionID: "session-2"}) {
		t.Fatal("non-OTP prefix failed to advance its exact bounded cursor", err)
	}
	second, err := repository.EraseUserAnonymizeMFAOTPInputPage(ctx, tx, scope, selection, UserAnonymizeMFAOTPInputPage{AfterSessionID: first.NextSessionID, Limit: 2})
	if err != nil || second != (UserAnonymizeMFAOTPInputPageResult{Examined: 1}) {
		t.Fatal("final prefix crossed the subject or returned a spurious continuation", err)
	}
	empty, err := repository.EraseUserAnonymizeMFAOTPInputPage(ctx, tx, scope, selection, UserAnonymizeMFAOTPInputPage{AfterSessionID: "session-3", Limit: 64})
	if err != nil || empty != (UserAnonymizeMFAOTPInputPageResult{}) {
		t.Fatal("exhausted native prefix was not an ordinary zero page", err)
	}
	var open int
	if err := tx.QueryRow(ctx, `SELECT 1`).Scan(&open); err != nil || open != 1 {
		t.Fatal("page took ownership of the borrowed transaction", err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	var after string
	if err := pool.Raw().QueryRow(ctx, `SELECT jsonb_agg(to_jsonb(s) ORDER BY session_id)::text FROM session_store.session_issuances s`).Scan(&after); err != nil || after != before {
		t.Fatal("page changed non-OTP or neighboring retained receipts", err)
	}
	for _, kind := range []string{"subject", "generation", "contract", "retention"} {
		t.Run(kind, func(t *testing.T) {
			wrong, selected := scope, selection
			switch kind {
			case "subject":
				wrong.UserID = "neighbor"
			case "generation":
				wrong.Generation++
			case "contract":
				selected.Contract.Version++
			case "retention":
				selected.RetentionPolicyVersion++
			}
			tx := begin()
			got, err := repository.EraseUserAnonymizeMFAOTPInputPage(ctx, tx, wrong, selected, UserAnonymizeMFAOTPInputPage{Limit: 2})
			if _, ok := errors.AsType[identity.ConflictError](err); !ok || got != (UserAnonymizeMFAOTPInputPageResult{}) {
				t.Fatal("wrong frozen MFA admission returned page progress", err)
			}
			if err := tx.Rollback(ctx); err != nil {
				t.Fatal(err)
			}
		})
	}
	// This narrow storage fixture deliberately attributes one receipt to an
	// absent original. It proves page failure on kernel Absent, not native OTP
	// verification or production receipt manufacture.
	if _, err := pool.Raw().Exec(ctx, `ALTER TABLE session_store.session_issuances DROP CONSTRAINT session_issuances_purpose_anonymous_v1;
 ALTER TABLE session_store.session_issuances ADD CONSTRAINT fixture_mfa_purpose CHECK(purpose IN('identity.session.issue','identity.anonymous.signin','identity.mfa.otp-verify'));
 UPDATE session_store.session_issuances SET purpose='identity.mfa.otp-verify' WHERE tenant_id='mfa-otp-page' AND session_id='session-3'`); err != nil {
		t.Fatal(err)
	}
	tx = begin()
	got, err := repository.EraseUserAnonymizeMFAOTPInputPage(ctx, tx, scope, selection, UserAnonymizeMFAOTPInputPage{Limit: 2})
	if err != nil || got.Examined != 2 || !got.More || got.Staged != 0 {
		t.Fatal("lookahead OTP was staged outside the bounded prefix", err)
	}
	got, err = repository.EraseUserAnonymizeMFAOTPInputPage(ctx, mfaOTPInputAbsentCommandTx{Tx: tx}, scope, selection, UserAnonymizeMFAOTPInputPage{AfterSessionID: "session-2", Limit: 2})
	if _, ok := errors.AsType[identity.ConflictError](err); !ok || got != (UserAnonymizeMFAOTPInputPageResult{}) {
		t.Fatal("selected missing original was silently skipped", err)
	}
	if err := tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
}

// The original-command absence seam leaves native admission and the page SQL
// real. This fixture has no OTP command storage suffix; the kernel's own tests
// and Reference composition separately exercise installed disposition storage.
type mfaOTPInputAbsentCommandTx struct{ pgx.Tx }

func (tx mfaOTPInputAbsentCommandTx) QueryRow(ctx context.Context, query string, args ...any) pgx.Row {
	if strings.HasPrefix(query, "SELECT c.state,c.terminal_class,c.preparation_profile,") {
		return mfaOTPInputAbsentCommandRow{}
	}
	return tx.Tx.QueryRow(ctx, query, args...)
}

type mfaOTPInputAbsentCommandRow struct{}

func (mfaOTPInputAbsentCommandRow) Scan(...any) error { return pgx.ErrNoRows }
