//go:build integration

package postgres

import (
	"crypto/sha256"
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/jackc/pgx/v5/pgconn"
)

func TestUserAnonymizeSSORecoveryDispositionMigrationPopulatedStagedRollout(t *testing.T) {
	ctx, pool, _ := anonymousSessionDatabase(t)
	c := Config{Schema: "session_store", MaximumDuration: time.Second}
	apply := func(step migrations.Migration) {
		t.Helper()
		if step.TransactionMode() == migrations.TransactionModeNone {
			if _, err := pool.Raw().Exec(ctx, step.UpSQL()); err != nil {
				t.Fatal("apply concurrent recovery index")
			}
			return
		}
		tx, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal("begin recovery migration")
		}
		defer tx.Rollback(ctx)
		if _, err := tx.Exec(ctx, step.UpSQL()); err != nil {
			t.Fatal("apply transactional recovery migration")
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatal("commit recovery migration")
		}
	}
	for _, source := range []migrations.Source{
		SSORecoverySessionMigrationSource{Schema: c.Schema, Version: 25},
		SSORecoverySessionUseMigrationSource{Schema: c.Schema, Version: 26},
	} {
		steps, err := source.Load(ctx)
		if err != nil || len(steps) != 1 {
			t.Fatal("load original recovery migration")
		}
		apply(steps[0])
	}
	insert := func(spec session.SSORecoverySessionSpec, used bool) session.SSORecoverySession {
		t.Helper()
		record := ssoRecoveryStorageRecord(t, spec)
		tx, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal("begin retained recovery fixture")
		}
		defer tx.Rollback(ctx)
		if err := InsertSSORecoverySession(ctx, preAuthTestTx{tx}, c, record); err != nil {
			t.Fatal("insert original recovery format")
		}
		if used {
			if err := UseSSORecoverySession(ctx, ssoRecoveryUseTestWork{preAuthTestTx{tx}}, c, record, ssoRecoveryUseCommand(t)); err != nil {
				t.Fatal("retain legitimate native one-use evidence")
			}
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatal("commit retained recovery fixture")
		}
		return record
	}
	var now time.Time
	if err := pool.Raw().QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		t.Fatal("sample fixture clock")
	}
	spec := ssoRecoveryStorageFixture(t)
	spec.IssuedAt = now.UTC().Add(-time.Minute + 123*time.Nanosecond)
	spec.ExpiresAt = spec.IssuedAt.Add(4 * time.Minute)
	spec.PreAuthExpiresAt = spec.IssuedAt.Add(5 * time.Minute)
	spec.CapabilityExpiresAt = spec.IssuedAt.Add(15 * time.Minute)
	original := insert(spec, true)
	payload, err := encodeSSORecoverySession(original)
	if err != nil {
		t.Fatal("encode original full recovery record")
	}
	fullRecordDigest := sha256.Sum256(payload)
	const snapshotSQL = `SELECT
 (to_jsonb(r)-'disposal_cascade_id'-'disposal_generation'-'disposal_record_sha256')::text,
 ctid::text,xmin::text,pg_relation_filenode('session_store.sso_recovery_sessions'::regclass)
 FROM session_store.sso_recovery_sessions r WHERE tenant_id=$1 AND session_id=$2`
	type retainedSnapshot struct {
		row, tuple, transaction string
		file                    uint32
	}
	snapshot := func() retainedSnapshot {
		t.Helper()
		var value retainedSnapshot
		if err := pool.Raw().QueryRow(ctx, snapshotSQL, string(spec.TenantID), string(spec.SessionID)).Scan(&value.row, &value.tuple, &value.transaction, &value.file); err != nil {
			t.Fatal("read retained recovery snapshot")
		}
		return value
	}
	const custodySQL = `SELECT count(*),string_agg(pg_get_indexdef(indexrelid),E'\n' ORDER BY indexrelid)
 FROM pg_index WHERE indrelid='session_store.sso_recovery_sessions'::regclass AND indisunique`
	var custodyCount int
	var custodyBefore string
	if err := pool.Raw().QueryRow(ctx, custodySQL).Scan(&custodyCount, &custodyBefore); err != nil || custodyCount != 5 {
		t.Fatal("original recovery storage requires five unique custody claims")
	}
	before := snapshot()
	steps, err := (UserAnonymizeSSORecoveryDispositionMigrationSource{Schema: c.Schema, Version: 171, ValidationVersion: 172}).Load(ctx)
	if err != nil || len(steps) != 2 {
		t.Fatal("load recovery disposition suffix")
	}
	apply(steps[0])
	if snapshot() != before {
		t.Fatal("disposition expansion rewrote the populated heap or retained evidence")
	}
	var validated bool
	const validatedSQL = `SELECT convalidated FROM pg_constraint
 WHERE conrelid='session_store.sso_recovery_sessions'::regclass AND conname='sso_recovery_sessions_record_disposition'`
	if err := pool.Raw().QueryRow(ctx, validatedSQL).Scan(&validated); err != nil || validated {
		t.Fatal("expansion must leave historical validation staged")
	}
	oldWrite := ssoRecoveryStorageFixture(t)
	insert(oldWrite, false)
	loaded, err := ReadSSORecoverySession(ctx, pool.Raw(), c, oldWrite.TenantID, oldWrite.SessionID)
	if err != nil {
		t.Fatal("old-format recovery insert unavailable before validation")
	}
	assertSSORecoveryStorageProjection(t, loaded, oldWrite)
	assertPartialRejected := func(assignment string) {
		t.Helper()
		_, err := pool.Raw().Exec(ctx, "UPDATE session_store.sso_recovery_sessions SET "+assignment+" WHERE tenant_id=$1 AND session_id=$2", string(spec.TenantID), string(spec.SessionID))
		failure, ok := errors.AsType[*pgconn.PgError](err)
		if !ok || failure.Code != "23514" || failure.ConstraintName != "sso_recovery_sessions_record_disposition" {
			t.Fatal("partial recovery disposition did not fail the pair constraint")
		}
	}
	assertPartialRejected("record=NULL")
	assertPartialRejected("origin=NULL")
	assertPartialRejected("record=NULL,origin=NULL,disposal_cascade_id='AAAAAAAAAAAAAAAAAAAAAQ',disposal_generation=1")
	const evidenceSQL = `SELECT
 (to_jsonb(r)-'record'-'origin'-'disposal_cascade_id'-'disposal_generation'-'disposal_record_sha256')::text,
 used_at IS NOT NULL AND use_command_id IS NOT NULL
 FROM session_store.sso_recovery_sessions r WHERE tenant_id=$1 AND session_id=$2`
	var evidenceBefore, evidenceAfter string
	var used bool
	if err := pool.Raw().QueryRow(ctx, evidenceSQL, string(spec.TenantID), string(spec.SessionID)).Scan(&evidenceBefore, &used); err != nil || !used {
		t.Fatal("populated fixture lacks original one-use evidence")
	}
	if tag, err := pool.Raw().Exec(ctx, `UPDATE session_store.sso_recovery_sessions
 SET record=NULL,origin=NULL,disposal_cascade_id='AAAAAAAAAAAAAAAAAAAAAQ',
 disposal_generation=18446744073709551615,disposal_record_sha256=$3
 WHERE tenant_id=$1 AND session_id=$2`, string(spec.TenantID), string(spec.SessionID), fullRecordDigest[:]); err != nil || tag.RowsAffected() != 1 {
		t.Fatal("store complete explicit recovery disposition")
	}
	var disposed bool
	if err := pool.Raw().QueryRow(ctx, `SELECT record IS NULL AND origin IS NULL
 AND disposal_cascade_id='AAAAAAAAAAAAAAAAAAAAAQ' AND disposal_generation=18446744073709551615
 AND disposal_record_sha256=$3 FROM session_store.sso_recovery_sessions WHERE tenant_id=$1 AND session_id=$2`,
		string(spec.TenantID), string(spec.SessionID), fullRecordDigest[:]).Scan(&disposed); err != nil || !disposed {
		t.Fatal("disposition did not clear both original payload and duplicated origin")
	}
	if err := pool.Raw().QueryRow(ctx, evidenceSQL, string(spec.TenantID), string(spec.SessionID)).Scan(&evidenceAfter, &used); err != nil || !used || evidenceAfter != evidenceBefore {
		t.Fatal("disposition changed unique claims, original times, digest or one-use evidence")
	}
	beforeValidation := snapshot()
	apply(steps[1])
	if err := pool.Raw().QueryRow(ctx, validatedSQL).Scan(&validated); err != nil || !validated {
		t.Fatal("separate validation must accept intact and disposed records")
	}
	if snapshot() != beforeValidation {
		t.Fatal("constraint validation rewrote the populated heap or retained evidence")
	}
	index, err := (UserAnonymizeSSORecoveryRecipientMigrationSource{Schema: c.Schema, Version: 173}).Load(ctx)
	if err != nil || len(index) != 1 {
		t.Fatal("load concurrent recipient-order index")
	}
	apply(index[0])
	var validIndex bool
	if err := pool.Raw().QueryRow(ctx, `SELECT indisvalid AND indisready
 FROM pg_index WHERE indexrelid='session_store.sso_recovery_sessions_recipient_order'::regclass`).Scan(&validIndex); err != nil || !validIndex {
		t.Fatal("recipient-order index is not ready and valid")
	}
	afterWrite := ssoRecoveryStorageFixture(t)
	insert(afterWrite, false)
	loaded, err = ReadSSORecoverySession(ctx, pool.Raw(), c, afterWrite.TenantID, afterWrite.SessionID)
	if err != nil {
		t.Fatal("old-format recovery insert unavailable after validation and indexing")
	}
	assertSSORecoveryStorageProjection(t, loaded, afterWrite)
	var custodyAfter string
	if err := pool.Raw().QueryRow(ctx, custodySQL).Scan(&custodyCount, &custodyAfter); err != nil || custodyCount != 5 || custodyAfter != custodyBefore {
		t.Fatal("migration changed original unique custody indexes")
	}
	for _, key := range []string{"session", "consume", "preauth", "capability", "digest"} {
		t.Run(key+" custody remains reserved", func(t *testing.T) {
			duplicate := ssoRecoveryStorageFixture(t)
			switch key {
			case "session":
				duplicate.SessionID = spec.SessionID
			case "consume":
				duplicate.ConsumeCommandID = spec.ConsumeCommandID
			case "preauth":
				duplicate.PreAuthID = spec.PreAuthID
			case "capability":
				duplicate.CapabilityID = spec.CapabilityID
			case "digest":
				duplicate.Lookup = spec.Lookup
			}
			duplicate = ssoRecoveryStorageCSRF(t, duplicate)
			tx, err := pool.Raw().Begin(ctx)
			if err != nil {
				t.Fatal("begin duplicate-custody fixture")
			}
			defer tx.Rollback(ctx)
			var forbidden identity.ForbiddenError
			if err := InsertSSORecoverySession(ctx, preAuthTestTx{tx}, c, ssoRecoveryStorageRecord(t, duplicate)); !errors.As(err, &forbidden) {
				t.Fatal("disposed recovery storage released an original unique custody claim")
			}
		})
	}
}
