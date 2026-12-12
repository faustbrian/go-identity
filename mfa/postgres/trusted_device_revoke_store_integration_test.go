//go:build integration

package mfapostgres

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"reflect"
	"strconv"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	"github.com/jackc/pgx/v5"
)

// Raw transactions and retained command/factor rows are storage-oracle seams,
// not public revocation authority. The future same-Work participant owns original
// session/proof authentication, owner serialization, audit and command recovery.
func TestTrustedDeviceRevokeRowsExactOneAndHistoricalRevisionPostgres(t *testing.T) {
	f := newTrustedDeviceRevokeStoreFixture(t)
	selected := insertTrustedDeviceRevokeStoreRow(t, f, "tenant-a", "storage-owner", f.factor, "deployment-a", "active", 11)
	sibling := insertTrustedDeviceRevokeStoreRow(t, f, "tenant-a", "storage-owner", f.factor, "deployment-b", "active", 29)
	foreignUser := seedTrustedDeviceRevokeStoreOwner(t, f, "tenant-a", "other-user")
	insertTrustedDeviceRevokeStoreRow(t, f, "tenant-a", "other-user", foreignUser, "deployment-a", "active", 7)
	foreignTenant := seedTrustedDeviceRevokeStoreOwner(t, f, "tenant-b", "storage-owner")
	insertTrustedDeviceRevokeStoreRow(t, f, "tenant-b", "storage-owner", foreignTenant, "deployment-a", "active", 13)
	first := trustedDeviceRevokeStoreBinding(t, f)
	second := trustedDeviceRevokeStoreBinding(t, f)
	protected := trustedDeviceRevokeStoreProtectedState(t, f)
	before := trustedDeviceRevokeStoreDevices(t, f, "")
	untouched := trustedDeviceRevokeStoreDevices(t, f, selected.DeviceID)
	now := time.Now().UTC().Truncate(time.Microsecond)

	tx := beginTrustedDeviceRevokeStoreTx(t, f)
	effect, err := stageTrustedDeviceRevokeRows(f.ctx, trustedDeviceRevokeStoreForTest(tx), first, selected.DeviceID, now)
	if err != nil {
		t.Fatal("stage exact owned device", err)
	}
	requireTrustedDeviceRevokeStoreEffect(t, effect, first, selected.DeviceID, 0, 1, []trustedDeviceRevokeRow{selected})
	if trustedDeviceRevokeStoreDevices(t, f, "") != before || trustedDeviceRevokeStoreRevision(t, f) != 0 {
		t.Fatal("uncommitted device transition or authority became visible")
	}
	if err := tx.Commit(f.ctx); err != nil {
		t.Fatal("commit selected-device storage transition", err)
	}
	requireTrustedDeviceRevokeStoreTombstones(t, f, first, now, 1, []trustedDeviceRevokeRow{selected})
	if trustedDeviceRevokeStoreDevices(t, f, selected.DeviceID) != untouched || trustedDeviceRevokeStoreRevision(t, f) != 1 {
		t.Fatal("one-device selection changed a sibling, foreign owner or more than one authority revision")
	}

	afterFirst := trustedDeviceRevokeStoreDevices(t, f, "")
	retry := beginTrustedDeviceRevokeStoreTx(t, f)
	repeated, err := stageTrustedDeviceRevokeRows(f.ctx, trustedDeviceRevokeStoreForTest(retry), first, selected.DeviceID, now.Add(time.Second))
	if err != nil {
		t.Fatal("read exact original staged effect on retry", err)
	}
	requireTrustedDeviceRevokeStoreEffect(t, repeated, first, selected.DeviceID, 0, 1, []trustedDeviceRevokeRow{selected})
	if err := retry.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	if trustedDeviceRevokeStoreDevices(t, f, "") != afterFirst || trustedDeviceRevokeStoreRevision(t, f) != 1 {
		t.Fatal("same-command retry rewrote its terminal device or advanced authority twice")
	}

	later := beginTrustedDeviceRevokeStoreTx(t, f)
	laterEffect, err := stageTrustedDeviceRevokeRows(f.ctx, trustedDeviceRevokeStoreForTest(later), second, sibling.DeviceID, now.Add(2*time.Second))
	if err != nil {
		t.Fatal("stage later independent device revocation", err)
	}
	requireTrustedDeviceRevokeStoreEffect(t, laterEffect, second, sibling.DeviceID, 1, 2, []trustedDeviceRevokeRow{sibling})
	if err := later.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	requireTrustedDeviceRevokeStoreTombstones(t, f, second, now.Add(2*time.Second), 2, []trustedDeviceRevokeRow{sibling})

	history := beginTrustedDeviceRevokeStoreTx(t, f)
	recovered, err := recoverTrustedDeviceRevokeRows(f.ctx, trustedDeviceRevokeStoreForTest(history).query, first, selected.DeviceID)
	if err != nil {
		t.Fatal("recover original selected-device history", err)
	}
	requireTrustedDeviceRevokeStoreEffect(t, recovered, first, selected.DeviceID, 0, 1, []trustedDeviceRevokeRow{selected})
	if trustedDeviceRevokeStoreRevision(t, f) != 2 || trustedDeviceRevokeStoreProtectedState(t, f) != protected {
		t.Fatal("history recovery changed current authority, command journal or factor state")
	}
}

func TestTrustedDeviceRevokeRowsSecondTransactionRollbackPostgres(t *testing.T) {
	f := newTrustedDeviceRevokeStoreFixture(t)
	firstRow := insertTrustedDeviceRevokeStoreRow(t, f, "tenant-a", "storage-owner", f.factor, "deployment-a", "active", 3)
	secondRow := insertTrustedDeviceRevokeStoreRow(t, f, "tenant-a", "storage-owner", f.factor, "deployment-b", "active", 8)
	first := trustedDeviceRevokeStoreBinding(t, f)
	second := trustedDeviceRevokeStoreBinding(t, f)
	protected := trustedDeviceRevokeStoreProtectedState(t, f)
	now := time.Now().UTC().Truncate(time.Microsecond)
	committed := beginTrustedDeviceRevokeStoreTx(t, f)
	if _, err := stageTrustedDeviceRevokeRows(f.ctx, trustedDeviceRevokeStoreForTest(committed), first, firstRow.DeviceID, now); err != nil {
		t.Fatal(err)
	}
	if err := committed.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	beforeRollback := trustedDeviceRevokeStoreDevices(t, f, "")

	rolledBack := beginTrustedDeviceRevokeStoreTx(t, f)
	effect, err := stageTrustedDeviceRevokeRows(f.ctx, trustedDeviceRevokeStoreForTest(rolledBack), second, secondRow.DeviceID, now.Add(time.Second))
	if err != nil {
		t.Fatal("stage second transaction", err)
	}
	requireTrustedDeviceRevokeStoreEffect(t, effect, second, secondRow.DeviceID, 1, 2, []trustedDeviceRevokeRow{secondRow})
	if trustedDeviceRevokeStoreDevices(t, f, "") != beforeRollback || trustedDeviceRevokeStoreRevision(t, f) != 1 {
		t.Fatal("second transaction exposed provisional rows or revision")
	}
	if err := rolledBack.Rollback(f.ctx); err != nil {
		t.Fatal(err)
	}
	if trustedDeviceRevokeStoreDevices(t, f, "") != beforeRollback || trustedDeviceRevokeStoreRevision(t, f) != 1 {
		t.Fatal("rollback retained second-command rows or authority revision")
	}
	history := beginTrustedDeviceRevokeStoreTx(t, f)
	absent, recoverErr := recoverTrustedDeviceRevokeRows(f.ctx, trustedDeviceRevokeStoreForTest(history).query, second, secondRow.DeviceID)
	requireTrustedDeviceRevokeStoreNoCommittedEffect(t, absent, recoverErr)
	if trustedDeviceRevokeStoreProtectedState(t, f) != protected {
		t.Fatal("storage transition or rollback modified journal or factor state")
	}
}

func TestTrustedDeviceRevokeRowsAllActiveAcrossDeploymentsPostgres(t *testing.T) {
	f := newTrustedDeviceRevokeStoreFixture(t)
	var expected []trustedDeviceRevokeRow
	for i := 0; i < 100; i++ {
		deployment := "deployment-" + strconv.Itoa(i%2)
		expected = append(expected, insertTrustedDeviceRevokeStoreRow(t, f, "tenant-a", "storage-owner", f.factor, deployment, "active", uint64(i+1)))
	}
	legacy := insertTrustedDeviceRevokeStoreRow(t, f, "tenant-a", "storage-owner", f.factor, "deployment-a", "revoked", 17)
	otherFactor := seedTrustedDeviceRevokeStoreOwner(t, f, "tenant-a", "other-user")
	otherUser := insertTrustedDeviceRevokeStoreRow(t, f, "tenant-a", "other-user", otherFactor, "deployment-a", "active", 19)
	foreignFactor := seedTrustedDeviceRevokeStoreOwner(t, f, "tenant-b", "storage-owner")
	foreign := insertTrustedDeviceRevokeStoreRow(t, f, "tenant-b", "storage-owner", foreignFactor, "deployment-a", "active", 31)
	binding := trustedDeviceRevokeStoreBinding(t, f)
	protected := trustedDeviceRevokeStoreProtectedState(t, f)
	retained := trustedDeviceRevokeStoreDevice(t, f, legacy.DeviceID)
	otherUserBefore := trustedDeviceRevokeStoreDevice(t, f, otherUser.DeviceID)
	foreignBefore := trustedDeviceRevokeStoreDevice(t, f, foreign.DeviceID)
	now := time.Now().UTC().Truncate(time.Microsecond)

	tx := beginTrustedDeviceRevokeStoreTx(t, f)
	effect, err := stageTrustedDeviceRevokeRows(f.ctx, trustedDeviceRevokeStoreForTest(tx), binding, "", now)
	if err != nil {
		t.Fatal("stage complete bounded owner set across deployments", err)
	}
	requireTrustedDeviceRevokeStoreEffect(t, effect, binding, "", 0, 1, expected)
	if err := tx.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	requireTrustedDeviceRevokeStoreTombstones(t, f, binding, now, 1, expected)
	retainedRowsUnchanged := trustedDeviceRevokeStoreDevice(t, f, legacy.DeviceID) == retained &&
		trustedDeviceRevokeStoreDevice(t, f, otherUser.DeviceID) == otherUserBefore &&
		trustedDeviceRevokeStoreDevice(t, f, foreign.DeviceID) == foreignBefore
	if trustedDeviceRevokeStoreRevision(t, f) != 1 || !retainedRowsUnchanged {
		t.Fatal("all-device transition changed a terminal row, foreign owner or more than one set revision")
	}
	history := beginTrustedDeviceRevokeStoreTx(t, f)
	recovered, err := recoverTrustedDeviceRevokeRows(f.ctx, trustedDeviceRevokeStoreForTest(history).query, binding, "")
	if err != nil {
		t.Fatal(err)
	}
	requireTrustedDeviceRevokeStoreEffect(t, recovered, binding, "", 0, 1, expected)
	if trustedDeviceRevokeStoreProtectedState(t, f) != protected {
		t.Fatal("all-device transition changed the command journal or factor authority")
	}
}

func TestTrustedDeviceRevokeRowsOversizedAllIsAtomicPostgres(t *testing.T) {
	f := newTrustedDeviceRevokeStoreFixture(t)
	for i := 0; i < 101; i++ {
		insertTrustedDeviceRevokeStoreRow(t, f, "tenant-a", "storage-owner", f.factor, "deployment-a", "active", uint64(i+1))
	}
	binding := trustedDeviceRevokeStoreBinding(t, f)
	before := trustedDeviceRevokeStoreDevices(t, f, "")
	protected := trustedDeviceRevokeStoreProtectedState(t, f)
	tx := beginTrustedDeviceRevokeStoreTx(t, f)
	effect, err := stageTrustedDeviceRevokeRows(f.ctx, trustedDeviceRevokeStoreForTest(tx), binding, "", time.Now().UTC().Truncate(time.Microsecond))
	if err == nil {
		t.Fatal("oversized all-device selection accepted a partial or unbounded transition")
	}
	requireTrustedDeviceRevokeStoreNoCommittedEffect(t, effect, err)
	// An application error must not leave the first 100 rows staged for a caller
	// that commits. An aborted PostgreSQL transaction may instead roll back here.
	if err := tx.Commit(f.ctx); err != nil && !errors.Is(err, pgx.ErrTxCommitRollback) {
		t.Fatal("finish denied oversized transaction", err)
	}
	if trustedDeviceRevokeStoreDevices(t, f, "") != before || trustedDeviceRevokeStoreRevision(t, f) != 0 || trustedDeviceRevokeStoreProtectedState(t, f) != protected {
		t.Fatal("oversized selection retained partial device, authority, journal or factor changes")
	}
}

func TestTrustedDeviceRevokeRowsNoActiveOrWrongTargetHasNoRevisionPostgres(t *testing.T) {
	f := newTrustedDeviceRevokeStoreFixture(t)
	terminal := insertTrustedDeviceRevokeStoreRow(t, f, "tenant-a", "storage-owner", f.factor, "deployment-a", "revoked", 5)
	otherFactor := seedTrustedDeviceRevokeStoreOwner(t, f, "tenant-a", "other-user")
	otherUser := insertTrustedDeviceRevokeStoreRow(t, f, "tenant-a", "other-user", otherFactor, "deployment-a", "active", 7)
	foreignFactor := seedTrustedDeviceRevokeStoreOwner(t, f, "tenant-b", "storage-owner")
	foreignTenant := insertTrustedDeviceRevokeStoreRow(t, f, "tenant-b", "storage-owner", foreignFactor, "deployment-a", "active", 9)
	missing, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	for _, revision := range []uint64{0, 7} {
		if revision != 0 {
			if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO identity_mfa.trusted_device_revocation_authorities(tenant_id,user_id,version) VALUES('tenant-a','storage-owner',$1::numeric)`, strconv.FormatUint(revision, 10)); err != nil {
				t.Fatal(err)
			}
		}
		for _, target := range []struct {
			name string
			id   mfa.TrustedDeviceID
		}{{"empty-active-set", ""}, {"unknown", mfa.TrustedDeviceID(missing)}, {"already-terminal", terminal.DeviceID}, {"other-user", otherUser.DeviceID}, {"other-tenant", foreignTenant.DeviceID}} {
			t.Run(strconv.FormatUint(revision, 10)+"/"+target.name, func(t *testing.T) {
				binding := trustedDeviceRevokeStoreBinding(t, f)
				before := trustedDeviceRevokeStoreDevices(t, f, "")
				protected := trustedDeviceRevokeStoreProtectedState(t, f)
				tx := beginTrustedDeviceRevokeStoreTx(t, f)
				effect, stageErr := stageTrustedDeviceRevokeRows(f.ctx, trustedDeviceRevokeStoreForTest(tx), binding, target.id, time.Now().UTC().Truncate(time.Microsecond))
				requireTrustedDeviceRevokeStoreNoCommittedEffect(t, effect, stageErr)
				if err := tx.Commit(f.ctx); err != nil && !errors.Is(err, pgx.ErrTxCommitRollback) {
					t.Fatal(err)
				}
				if trustedDeviceRevokeStoreDevices(t, f, "") != before || trustedDeviceRevokeStoreRevision(t, f) != revision || trustedDeviceRevokeStoreProtectedState(t, f) != protected {
					t.Fatal("no-op or wrong-owner target changed devices, revision, journal or factor state")
				}
			})
		}
	}
}

func TestTrustedDeviceRevokeRowsHistoryRejectsObservableTargetMismatchPostgres(t *testing.T) {
	f := newTrustedDeviceRevokeStoreFixture(t)
	first := insertTrustedDeviceRevokeStoreRow(t, f, "tenant-a", "storage-owner", f.factor, "deployment-a", "active", 2)
	second := insertTrustedDeviceRevokeStoreRow(t, f, "tenant-a", "storage-owner", f.factor, "deployment-b", "active", 4)
	binding := trustedDeviceRevokeStoreBinding(t, f)
	tx := beginTrustedDeviceRevokeStoreTx(t, f)
	if _, err := stageTrustedDeviceRevokeRows(f.ctx, trustedDeviceRevokeStoreForTest(tx), binding, "", time.Now().UTC().Truncate(time.Microsecond)); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	before := trustedDeviceRevokeStoreDevices(t, f, "")
	protected := trustedDeviceRevokeStoreProtectedState(t, f)
	missing, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	// Tombstones can disprove a one-device request for an original multi-row
	// effect. Original all-with-one versus one selection needs the coordinator's
	// authenticated command plan/fingerprint, not another storage authority.
	for _, target := range []mfa.TrustedDeviceID{first.DeviceID, second.DeviceID, mfa.TrustedDeviceID(missing)} {
		for _, mode := range []string{"recover", "stage"} {
			t.Run(mode+"/"+string(target), func(t *testing.T) {
				attempt := beginTrustedDeviceRevokeStoreTx(t, f)
				var effect trustedDeviceRevokeEffect
				var err error
				if mode == "recover" {
					effect, err = recoverTrustedDeviceRevokeRows(f.ctx, trustedDeviceRevokeStoreForTest(attempt).query, binding, target)
				} else {
					effect, err = stageTrustedDeviceRevokeRows(f.ctx, trustedDeviceRevokeStoreForTest(attempt), binding, target, time.Now().UTC().Truncate(time.Microsecond))
				}
				if err == nil {
					t.Fatal("changed target silently reinterpreted original multi-device command")
				}
				requireTrustedDeviceRevokeStoreNoCommittedEffect(t, effect, err)
				if err := attempt.Rollback(f.ctx); err != nil {
					t.Fatal(err)
				}
			})
		}
	}
	if trustedDeviceRevokeStoreDevices(t, f, "") != before || trustedDeviceRevokeStoreRevision(t, f) != 1 || trustedDeviceRevokeStoreProtectedState(t, f) != protected {
		t.Fatal("mismatched history changed original tombstones, authority, journal or factor state")
	}
}

func newTrustedDeviceRevokeStoreFixture(t *testing.T) *trustedDeviceRevokeStorageFixture {
	t.Helper()
	f := newTrustedDeviceRevokeStorageFixture(t)
	for _, step := range f.suffix(t) {
		f.apply(t, step)
	}
	return f
}

func beginTrustedDeviceRevokeStoreTx(t *testing.T, f *trustedDeviceRevokeStorageFixture) pgx.Tx {
	t.Helper()
	tx, err := f.pool.Raw().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tx.Rollback(context.Background()) })
	return tx
}

// Only this storage fixture adapts a raw transaction. Production uses the
// bounded Work/RecoveryWork adapters without a driver or connection escape.
func trustedDeviceRevokeStoreForTest(tx pgx.Tx) trustedDeviceRevokeStore {
	return trustedDeviceRevokeStore{
		query: func(ctx context.Context, statement string, args ...any) (trustedDeviceRevokeRows, error) {
			return tx.Query(ctx, statement, args...)
		},
		exec: func(ctx context.Context, statement string, args ...any) (int64, error) {
			tag, err := tx.Exec(ctx, statement, args...)
			return tag.RowsAffected(), err
		},
	}
}

func trustedDeviceRevokeStoreBinding(t *testing.T, f *trustedDeviceRevokeStorageFixture) identity.CommandBinding {
	t.Helper()
	raw := trustedDeviceRevokeStoreCommand(t, f, "tenant-a", "identity.mfa.trusted-device-revoke")
	return identity.CommandBinding{
		CommandID: identity.CommandID(base64.RawURLEncoding.EncodeToString(raw)), TenantID: "tenant-a", UserID: "storage-owner",
		ActorID: "storage-owner", ActorKind: authorization.SubjectUser, RecordID: "storage-owner",
		OperationID: "identity.mfa.trusted-device-revoke", SchemaID: "mfa-trusted-device-revoke", SchemaVersion: 1,
		PolicyID: "device-revoke", PolicyVersion: 1, CorrelationID: "device-revoke-storage",
	}
}

func trustedDeviceRevokeStoreCommand(t *testing.T, f *trustedDeviceRevokeStorageFixture, tenant, purpose string) []byte {
	t.Helper()
	raw := f.command(t, tenant, purpose)
	// This is the existing committed-row storage fixture, not a coordinator
	// receipt or an authorization grant. The helper under test must preserve it.
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE identity.commands SET state='committed',generation=1,attempt=1,lease_owner=$1,lease_until=now(),heartbeat_at=now(),created_at=now(),updated_at=now(),result_version=1,terminal_class='committed',result=decode('01','hex'),terminal_at=now() WHERE command_id=$1`, raw); err != nil {
		t.Fatal("seed actual committed command row", err)
	}
	return raw
}

func seedTrustedDeviceRevokeStoreOwner(t *testing.T, f *trustedDeviceRevokeStorageFixture, tenant, user string) string {
	t.Helper()
	seedForeignPasskeyChallengeFactor(t, f.ctx, f.pool, tenant, user, time.Now().UTC().Truncate(time.Microsecond))
	t.Cleanup(func() {
		if _, err := f.pool.Raw().Exec(f.ctx, `DELETE FROM identity_mfa.trusted_devices WHERE tenant_id=$1 AND user_id=$2`, tenant, user); err != nil {
			t.Error("remove dependent owned device fixtures before factor cleanup", err)
		}
	})
	var factor string
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT factor_id FROM identity_mfa.totp_factors WHERE tenant_id=$1 AND user_id=$2`, tenant, user).Scan(&factor); err != nil {
		t.Fatal(err)
	}
	return factor
}

func insertTrustedDeviceRevokeStoreRow(t *testing.T, f *trustedDeviceRevokeStorageFixture, tenant, user, factor, deployment, state string, version uint64) trustedDeviceRevokeRow {
	t.Helper()
	id, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	command := trustedDeviceRevokeStoreCommand(t, f, tenant, "identity.mfa.totp-verify")
	digest := sha256.Sum256([]byte(id))
	const insert = `INSERT INTO identity_mfa.trusted_devices(
tenant_id,user_id,device_id,deployment,state,version,digest_version,digest,issued_at,expires_at,
factor_id,enrollment_version,factor_authority_version,issuing_command_id,issuing_purpose,
primary_command_id,continuation_id,continuation_scope_digest,continuation_version,
session_schema,session_id,session_version,family_id,family_version,session_digest_version,session_digest,session_authority)
VALUES($1,$2,$3,$4,$5,$6::numeric,1,$7,clock_timestamp()-interval '1 hour',clock_timestamp()+interval '24 hours',
$8,1,1,$9,'identity.mfa.totp-verify',$3,$3,$7,1,'fixture_session',$3,1,$3,1,1,$7,'{}'::jsonb)`
	if _, err := f.pool.Raw().Exec(f.ctx, insert, tenant, user, string(id), deployment, state, strconv.FormatUint(version, 10), digest[:], factor, command); err != nil {
		t.Fatal("seed retained native device row", err)
	}
	return trustedDeviceRevokeRow{TenantID: identity.TenantID(tenant), UserID: identity.UserID(user), DeviceID: mfa.TrustedDeviceID(id), BeforeVersion: version, AfterVersion: version + 1}
}

func requireTrustedDeviceRevokeStoreEffect(t *testing.T, effect trustedDeviceRevokeEffect, binding identity.CommandBinding, device mfa.TrustedDeviceID, before, after uint64, expected []trustedDeviceRevokeRow) {
	t.Helper()
	if effect.validate() != nil || effect.Binding != binding || effect.DeviceID != device || effect.AuthorityBefore != before || effect.AuthorityAfter != after || len(effect.Rows) != len(expected) {
		t.Fatal("effect lost exact command, target, changed count or independent original revision")
	}
	want := make(map[mfa.TrustedDeviceID]trustedDeviceRevokeRow, len(expected))
	for _, row := range expected {
		want[row.DeviceID] = row
	}
	for _, row := range effect.Rows {
		if original, found := want[row.DeviceID]; !found || row != original {
			t.Fatal("effect substituted a device, owner or before/after row version")
		}
		delete(want, row.DeviceID)
	}
	if len(want) != 0 {
		t.Fatal("effect omitted an original selected device")
	}
}

func requireTrustedDeviceRevokeStoreNoCommittedEffect(t *testing.T, effect trustedDeviceRevokeEffect, err error) {
	t.Helper()
	if len(effect.Rows) != 0 || effect.AuthorityAfter != effect.AuthorityBefore {
		t.Fatal("denial or no-op exposed a partial changed set or new authority revision")
	}
	if err == nil && !reflect.DeepEqual(effect, trustedDeviceRevokeEffect{}) && effect.validate() != nil {
		t.Fatal("no-op returned a malformed nonzero effect")
	}
	if _, resultErr := effect.result(identity.CommitOutcomeCommitted); resultErr == nil {
		t.Fatal("no-op or denial fabricated a downstream committed observation")
	}
}

func requireTrustedDeviceRevokeStoreTombstones(t *testing.T, f *trustedDeviceRevokeStorageFixture, binding identity.CommandBinding, now time.Time, revision uint64, expected []trustedDeviceRevokeRow) {
	t.Helper()
	rows, err := f.pool.Raw().Query(f.ctx, `SELECT device_id,version::text,revoked_at,revocation_authority_version::text FROM identity_mfa.trusted_devices WHERE tenant_id=$1 AND user_id=$2 AND state='revoked' AND revoked_command_id=$3 AND revoked_purpose='identity.mfa.trusted-device-revoke' ORDER BY device_id`, string(binding.TenantID), string(binding.UserID), mustContinuationCommandBytes(string(binding.CommandID)))
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	want := make(map[mfa.TrustedDeviceID]trustedDeviceRevokeRow, len(expected))
	for _, row := range expected {
		want[row.DeviceID] = row
	}
	for rows.Next() {
		var device, version, authority string
		var revokedAt time.Time
		if err := rows.Scan(&device, &version, &revokedAt, &authority); err != nil {
			t.Fatal(err)
		}
		original, found := want[mfa.TrustedDeviceID(device)]
		if !found || version != strconv.FormatUint(original.AfterVersion, 10) || authority != strconv.FormatUint(revision, 10) || !revokedAt.Equal(now) {
			t.Fatal("persisted tombstone differs from exact original device transition")
		}
		delete(want, mfa.TrustedDeviceID(device))
	}
	if err := rows.Err(); err != nil || len(want) != 0 {
		t.Fatal("missing original device tombstones", err)
	}
}

func trustedDeviceRevokeStoreRevision(t *testing.T, f *trustedDeviceRevokeStorageFixture) uint64 {
	t.Helper()
	var value string
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT COALESCE((SELECT version::text FROM identity_mfa.trusted_device_revocation_authorities WHERE tenant_id='tenant-a' AND user_id='storage-owner'),'0')`).Scan(&value); err != nil {
		t.Fatal(err)
	}
	revision, err := strconv.ParseUint(value, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	return revision
}

func trustedDeviceRevokeStoreDevices(t *testing.T, f *trustedDeviceRevokeStorageFixture, exclude mfa.TrustedDeviceID) string {
	t.Helper()
	var snapshot string
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT COALESCE(jsonb_agg(to_jsonb(d) ORDER BY tenant_id,user_id,device_id),'[]'::jsonb)::text FROM identity_mfa.trusted_devices d WHERE device_id<>$1`, string(exclude)).Scan(&snapshot); err != nil {
		t.Fatal(err)
	}
	return snapshot
}

func trustedDeviceRevokeStoreDevice(t *testing.T, f *trustedDeviceRevokeStorageFixture, device mfa.TrustedDeviceID) string {
	t.Helper()
	var snapshot string
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT to_jsonb(d)::text FROM identity_mfa.trusted_devices d WHERE device_id=$1`, string(device)).Scan(&snapshot); err != nil {
		t.Fatal(err)
	}
	return snapshot
}

func trustedDeviceRevokeStoreProtectedState(t *testing.T, f *trustedDeviceRevokeStorageFixture) string {
	t.Helper()
	var snapshot string
	const query = `SELECT jsonb_build_object(
'commands',(SELECT jsonb_agg(to_jsonb(c) ORDER BY tenant_id,purpose,command_id) FROM identity.commands c),
'claims',(SELECT jsonb_agg(to_jsonb(c) ORDER BY command_id) FROM identity.identity_command_id_claims c),
'users',(SELECT jsonb_agg(to_jsonb(u) ORDER BY tenant_id,user_id) FROM identity.users u),
'factors',(SELECT jsonb_agg(to_jsonb(f) ORDER BY tenant_id,factor_id) FROM identity_mfa.totp_factors f),
'factor_authorities',(SELECT jsonb_agg(to_jsonb(a) ORDER BY tenant_id,user_id) FROM identity_mfa.factor_authorities a),
'device_issuance',(SELECT jsonb_agg(to_jsonb(d)-ARRAY['state','version','revoked_command_id','revoked_purpose','revoked_at','revocation_authority_version'] ORDER BY tenant_id,user_id,device_id) FROM identity_mfa.trusted_devices d),
'other_device_authorities',(SELECT jsonb_agg(to_jsonb(a) ORDER BY tenant_id,user_id) FROM identity_mfa.trusted_device_revocation_authorities a WHERE tenant_id<>'tenant-a' OR user_id<>'storage-owner'))::text`
	if err := f.pool.Raw().QueryRow(f.ctx, query).Scan(&snapshot); err != nil {
		t.Fatal(err)
	}
	return snapshot
}
