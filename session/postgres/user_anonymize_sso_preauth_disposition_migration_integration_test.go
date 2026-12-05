//go:build integration

package postgres

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/jackc/pgx/v5/pgconn"
)

func TestUserAnonymizeSSOPreAuthDispositionMigrationPopulatedStagedRollout(t *testing.T) {
	ctx, pool, _ := anonymousSessionDatabase(t)
	c := Config{Schema: "session_store", MaximumDuration: time.Second}
	apply := func(step migrations.Migration) {
		t.Helper()
		tx, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal("begin pre-auth migration")
		}
		defer tx.Rollback(ctx)
		if _, err := tx.Exec(ctx, step.UpSQL()); err != nil {
			t.Fatal("apply transactional pre-auth migration")
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatal("commit pre-auth migration")
		}
	}
	base, err := (PreAuthMigrationSource{Schema: c.Schema, Version: 25}).Load(ctx)
	if err != nil || len(base) != 1 {
		t.Fatal("load original pre-auth migration")
	}
	apply(base[0])
	var now time.Time
	if err := pool.Raw().QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		t.Fatal("sample disposable fixture clock")
	}
	now = now.UTC().Add(-time.Second + 123*time.Nanosecond)

	type retainedFlow struct {
		record  session.PreAuthTransaction
		tenant  identity.TenantID
		id      identity.PreAuthTransactionID
		payload []byte
	}
	retain := func(record session.PreAuthTransaction, spec session.PreAuthTransactionSpec) retainedFlow {
		t.Helper()
		payload, err := encodePreAuth(record)
		if err != nil {
			t.Fatal("encode original full pre-auth record")
		}
		return retainedFlow{record: record, tenant: spec.Binding.Intent.TenantID, id: spec.Binding.ID, payload: payload}
	}
	insertOrdinary := func() retainedFlow {
		t.Helper()
		spec, err := testPreAuth(t, now).Bindings()
		if err != nil {
			t.Fatal("prepare ordinary pre-auth fixture")
		}
		spec.Binding.ID, err = identity.NewPreAuthTransactionID()
		if err != nil {
			t.Fatal("allocate ordinary fixture identity")
		}
		copy(spec.Cookie.Sum[:], []byte(spec.Binding.ID))
		record, err := session.NewPreAuthTransaction(spec)
		if err != nil {
			t.Fatal("construct ordinary pre-auth fixture")
		}
		tx, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal("begin old-format ordinary writer")
		}
		defer tx.Rollback(ctx)
		if err := InsertPreAuth(ctx, preAuthTestTx{tx}, c, record); err != nil {
			t.Fatal("old-format ordinary writer rejected")
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatal("commit old-format ordinary writer")
		}
		return retain(record, spec)
	}
	insertRecovery := func(state string) retainedFlow {
		t.Helper()
		original, use, cookie, key := ssoRecoveryConsumeFixture(t, now)
		bound, err := original.SSORecoveryBindings()
		if err != nil {
			t.Fatal("prepare scoped SSO fixture")
		}
		bound.Transaction.Binding.ID, err = identity.NewPreAuthTransactionID()
		if err != nil {
			t.Fatal("allocate SSO fixture identity")
		}
		bound.Transaction.Cookie, err = cookie.SSORecoveryPreAuthDigest(key, bound.Transaction.Binding, bound.Scope)
		if err != nil {
			t.Fatal("bind fixture cookie to exact SSO scope")
		}
		original, err = session.NewSSORecoveryPreAuthTransaction(bound)
		if err != nil {
			t.Fatal("construct original scoped SSO record")
		}
		use.Command.CommandID, err = identity.NewCommandID()
		if err != nil {
			t.Fatal("allocate original SSO use command")
		}
		use.Command.CorrelationID = string(use.Command.CommandID)
		tx, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal("begin old-format SSO writer")
		}
		defer tx.Rollback(ctx)
		q := preAuthTestTx{tx}
		if err := insertPreAuthProfile(ctx, q, c, original, session.PreAuthProviderBinding{}, true); err != nil {
			t.Fatal("insert original scoped SSO record")
		}
		switch state {
		case "issued":
		case "reserved":
			if err := transitionSelectedPreAuth(ctx, q, c, original, use, preAuthTransitionSelection{ssoRecovery: bound.Scope}); err != nil {
				t.Fatal("retain actual SSO reservation custody")
			}
		case "consumed":
			if err := ConsumeSSORecoveryPreAuth(ctx, q, c, original, use, bound.Scope, bound.Transaction.Binding.Intent.Origin, cookie, key); err != nil {
				t.Fatal("retain actual SSO consumption custody")
			}
		default:
			t.Fatal("unknown fixture state")
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatal("commit original SSO state")
		}
		var storedState, version, generation string
		var command, fingerprint []byte
		if err := pool.Raw().QueryRow(ctx, `SELECT state,version::text,command_id,fingerprint,COALESCE(generation::text,'')
 FROM session_store.preauth_transactions WHERE tenant_id=$1 AND flow_id=$2`, string(bound.Transaction.Binding.Intent.TenantID), string(bound.Transaction.Binding.ID)).Scan(&storedState, &version, &command, &fingerprint, &generation); err != nil || storedState != state {
			t.Fatal("read original SSO state and use evidence")
		}
		if state == "issued" {
			if version != "1" || command != nil || fingerprint != nil || generation != "" {
				t.Fatal("issued SSO fixture acquired use evidence")
			}
		} else {
			wantVersion := "2"
			if state == "consumed" {
				wantVersion = "3"
			}
			if version != wantVersion || !bytes.Equal(command, mustCommandBytes(t, use.Command.CommandID)) || !bytes.Equal(fingerprint, use.Fingerprint[:]) || generation != "1" {
				t.Fatal("original SSO fixture lost exact native one-use evidence")
			}
		}
		return retain(original, bound.Transaction)
	}
	ordinary := insertOrdinary()
	issued, consumed, reserved := insertRecovery("issued"), insertRecovery("consumed"), insertRecovery("reserved")
	originals := []retainedFlow{ordinary, issued, consumed, reserved}

	type retainedSnapshot struct {
		row, tuple, transaction string
		file                    uint32
	}
	snapshot := func(flow retainedFlow) retainedSnapshot {
		t.Helper()
		var value retainedSnapshot
		if err := pool.Raw().QueryRow(ctx, `SELECT
 (to_jsonb(p)-'disposal_cascade_id'-'disposal_generation'-'disposal_record_sha256'-'disposal_profile_sha256')::text,
 ctid::text,xmin::text,pg_relation_filenode('session_store.preauth_transactions'::regclass)
 FROM session_store.preauth_transactions p WHERE tenant_id=$1 AND flow_id=$2`, string(flow.tenant), string(flow.id)).Scan(&value.row, &value.tuple, &value.transaction, &value.file); err != nil {
			t.Fatal("read exact retained pre-auth snapshot")
		}
		return value
	}
	assertReadable := func(flow retainedFlow, recovery bool) {
		t.Helper()
		var loaded session.PreAuthTransaction
		var err error
		if recovery {
			loaded, err = ReadSSORecoveryPreAuth(ctx, pool.Raw(), c, flow.tenant, flow.id)
		} else {
			loaded, err = ReadPreAuth(ctx, pool.Raw(), c, flow.tenant, flow.id)
		}
		if err != nil {
			t.Fatal("original pre-auth profile unavailable")
		}
		payload, err := encodePreAuth(loaded)
		if err != nil || !bytes.Equal(payload, flow.payload) {
			t.Fatal("original scope, cookie, policy, nonce or timeline changed")
		}
	}
	before := make([]retainedSnapshot, len(originals))
	for i, flow := range originals {
		before[i] = snapshot(flow)
	}
	const custodySQL = `SELECT count(*),string_agg(pg_get_indexdef(indexrelid),E'\n' ORDER BY indexrelid)
 FROM pg_index WHERE indrelid='session_store.preauth_transactions'::regclass AND indisunique`
	var custodyCount int
	var custodyBefore string
	if err := pool.Raw().QueryRow(ctx, custodySQL).Scan(&custodyCount, &custodyBefore); err != nil || custodyCount != 2 {
		t.Fatal("original flow identity and cookie digest require two unique custody claims")
	}
	steps, err := (UserAnonymizeSSOPreAuthDispositionMigrationSource{Schema: c.Schema, Version: 181, ValidationVersion: 182}).Load(ctx)
	if err != nil || len(steps) != 2 {
		t.Fatal("load pre-auth disposition suffix")
	}
	apply(steps[0])
	for i, flow := range originals {
		if snapshot(flow) != before[i] {
			t.Fatal("expansion rewrote populated pre-auth bytes, tuple or heap")
		}
		assertReadable(flow, i != 0)
	}
	const validatedSQL = `SELECT convalidated FROM pg_constraint
 WHERE conrelid='session_store.preauth_transactions'::regclass AND conname='preauth_transactions_record_disposition'`
	var validated bool
	if err := pool.Raw().QueryRow(ctx, validatedSQL).Scan(&validated); err != nil || validated {
		t.Fatal("expansion must leave historical validation staged")
	}
	assertReadable(insertOrdinary(), false)
	assertReadable(insertRecovery("issued"), true)

	// These direct updates are isolated DDL-constraint fixtures, not a disposal
	// consumer or production authority. The profile marker is synthetic: this
	// fixture proves its storage shape, not the native profile-digest derivation.
	const profileMarker = ",disposal_profile_sha256=decode(repeat('02',32),'hex')"
	const recordDisposition = "record=NULL,disposal_cascade_id='AAAAAAAAAAAAAAAAAAAAAQ',disposal_generation=1,disposal_record_sha256=decode(repeat('01',32),'hex')"
	const completeDisposition = recordDisposition + profileMarker
	assertRejected := func(t *testing.T, flow retainedFlow, assignment string) {
		t.Helper()
		_, err := pool.Raw().Exec(ctx, "UPDATE session_store.preauth_transactions SET "+assignment+" WHERE tenant_id=$1 AND flow_id=$2", string(flow.tenant), string(flow.id))
		failure, ok := errors.AsType[*pgconn.PgError](err)
		if !ok || failure.Code != "23514" || failure.ConstraintName != "preauth_transactions_record_disposition" {
			t.Fatal("malformed pre-auth disposition did not fail its pair constraint")
		}
	}
	for name, assignment := range map[string]string{
		"missing markers":     "record=NULL",
		"cascade only":        "disposal_cascade_id='AAAAAAAAAAAAAAAAAAAAAQ'",
		"generation only":     "disposal_generation=1",
		"digest only":         "disposal_record_sha256=decode(repeat('01',32),'hex')",
		"retained payload":    "disposal_cascade_id='AAAAAAAAAAAAAAAAAAAAAQ',disposal_generation=1,disposal_record_sha256=decode(repeat('01',32),'hex')",
		"missing cascade":     "record=NULL,disposal_generation=1,disposal_record_sha256=decode(repeat('01',32),'hex')",
		"missing generation":  "record=NULL,disposal_cascade_id='AAAAAAAAAAAAAAAAAAAAAQ',disposal_record_sha256=decode(repeat('01',32),'hex')",
		"missing digest":      "record=NULL,disposal_cascade_id='AAAAAAAAAAAAAAAAAAAAAQ',disposal_generation=1",
		"malformed cascade":   "record=NULL,disposal_cascade_id='not-canonical',disposal_generation=1,disposal_record_sha256=decode(repeat('01',32),'hex')",
		"wrong digest length": "record=NULL,disposal_cascade_id='AAAAAAAAAAAAAAAAAAAAAQ',disposal_generation=1,disposal_record_sha256=decode(repeat('01',31),'hex')",
		"zero digest":         "record=NULL,disposal_cascade_id='AAAAAAAAAAAAAAAAAAAAAQ',disposal_generation=1,disposal_record_sha256=decode(repeat('00',32),'hex')",
	} {
		t.Run(name, func(t *testing.T) { assertRejected(t, issued, assignment+profileMarker) })
	}
	assertRejected(t, issued, recordDisposition)
	assertRejected(t, issued, recordDisposition+",disposal_profile_sha256=decode(repeat('02',31),'hex')")
	assertRejected(t, issued, recordDisposition+",disposal_profile_sha256=decode(repeat('00',32),'hex')")
	assertRejected(t, issued, "disposal_profile_sha256=decode(repeat('02',32),'hex')")
	for _, generation := range []string{"0", "-1", "1.5", "1.0", "18446744073709551616", "'NaN'", "'Infinity'", "'-Infinity'"} {
		t.Run("invalid generation "+generation, func(t *testing.T) {
			assertRejected(t, issued, "record=NULL,disposal_cascade_id='AAAAAAAAAAAAAAAAAAAAAQ',disposal_generation="+generation+",disposal_record_sha256=decode(repeat('01',32),'hex')"+profileMarker)
		})
	}
	assertRejected(t, reserved, completeDisposition)
	if snapshot(reserved) != before[3] {
		t.Fatal("rejected reserved disposition changed original custody")
	}

	const evidenceSQL = `SELECT (to_jsonb(p)-'record'-'disposal_cascade_id'-'disposal_generation'-'disposal_record_sha256'-'disposal_profile_sha256')::text
 FROM session_store.preauth_transactions p WHERE tenant_id=$1 AND flow_id=$2`
	for i, flow := range []retainedFlow{issued, consumed} {
		var evidenceBefore, evidenceAfter string
		if err := pool.Raw().QueryRow(ctx, evidenceSQL, string(flow.tenant), string(flow.id)).Scan(&evidenceBefore); err != nil {
			t.Fatal("read original non-payload pre-auth evidence")
		}
		digest := sha256.Sum256(flow.payload)
		profileDigest := sha256.Sum256([]byte("disposable pre-auth browser-profile shape fixture"))
		generation := []string{"1", "18446744073709551615"}[i]
		if tag, err := pool.Raw().Exec(ctx, `UPDATE session_store.preauth_transactions
 SET record=NULL,disposal_cascade_id='AAAAAAAAAAAAAAAAAAAAAQ',disposal_generation=$3::numeric,disposal_record_sha256=$4,disposal_profile_sha256=$5
 WHERE tenant_id=$1 AND flow_id=$2`, string(flow.tenant), string(flow.id), generation, digest[:], profileDigest[:]); err != nil || tag.RowsAffected() != 1 {
			t.Fatal("complete issued or consumed disposition fixture rejected")
		}
		var disposed bool
		if err := pool.Raw().QueryRow(ctx, `SELECT record IS NULL AND disposal_cascade_id='AAAAAAAAAAAAAAAAAAAAAQ'
 AND disposal_generation=$3::numeric AND disposal_record_sha256=$4 AND disposal_profile_sha256=$5
 FROM session_store.preauth_transactions WHERE tenant_id=$1 AND flow_id=$2`, string(flow.tenant), string(flow.id), generation, digest[:], profileDigest[:]).Scan(&disposed); err != nil || !disposed {
			t.Fatal("disposition fixture lost full-record digest, profile digest or complete markers")
		}
		if err := pool.Raw().QueryRow(ctx, evidenceSQL, string(flow.tenant), string(flow.id)).Scan(&evidenceAfter); err != nil || evidenceAfter != evidenceBefore {
			t.Fatal("disposition fixture changed identity, state, versions, cookie digest, deadlines or original use evidence")
		}
		assertRejected(t, flow, "disposal_record_sha256=NULL")
		assertRejected(t, flow, "disposal_profile_sha256=NULL")
		assertRejected(t, flow, "record=decode('01','hex')")
		tx, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal("begin disposed flow duplicate fixture")
		}
		duplicateErr := insertPreAuthProfile(ctx, preAuthTestTx{tx}, c, flow.record, session.PreAuthProviderBinding{}, true)
		if err := tx.Rollback(ctx); err != nil {
			t.Fatal("rollback disposed flow duplicate fixture")
		}
		var forbidden identity.ForbiddenError
		if !errors.As(duplicateErr, &forbidden) {
			t.Fatal("disposed SSO record released original flow or cookie custody")
		}
	}
	beforeValidation := make([]retainedSnapshot, len(originals))
	for i, flow := range originals {
		beforeValidation[i] = snapshot(flow)
	}
	apply(steps[1])
	if err := pool.Raw().QueryRow(ctx, validatedSQL).Scan(&validated); err != nil || !validated {
		t.Fatal("separate validation must accept intact, reserved and explicitly disposed populations")
	}
	for i, flow := range originals {
		if snapshot(flow) != beforeValidation[i] {
			t.Fatal("validation rewrote retained pre-auth bytes, tuple or heap")
		}
	}
	assertReadable(ordinary, false)
	assertReadable(reserved, true)
	assertReadable(insertOrdinary(), false)
	assertReadable(insertRecovery("issued"), true)
	assertRejected(t, reserved, completeDisposition)
	var custodyAfter string
	if err := pool.Raw().QueryRow(ctx, custodySQL).Scan(&custodyCount, &custodyAfter); err != nil || custodyCount != 2 || custodyAfter != custodyBefore {
		t.Fatal("disposition migration changed original unique identity or cookie-digest custody")
	}
}
