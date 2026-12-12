//go:build integration

package mfapostgres

import (
	"context"
	"crypto/sha256"
	"reflect"
	"testing"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	migrationdb "github.com/faustbrian/go-migrations/v3/postgres"
	"github.com/jackc/pgx/v5/stdlib"
)

func TestTrustedDeviceUseMigrationPreservesPopulatedRevocationHistoryPostgres(t *testing.T) {
	f := newTrustedDeviceRevokeStorageFixture(t)
	active := f.insertDevice(t, "active", "deployment-a")
	revoked := f.insertDevice(t, "revoked", "deployment-b")
	for _, step := range f.suffix(t) {
		f.apply(t, step)
	}
	snapshotRows := func() string {
		t.Helper()
		var snapshot string
		if err := f.pool.Raw().QueryRow(f.ctx, `SELECT jsonb_agg(to_jsonb(d) ORDER BY device_id)::text FROM identity_mfa.trusted_devices d`).Scan(&snapshot); err != nil {
			t.Fatal(err)
		}
		return snapshot
	}
	beforeRows := snapshotRows()
	const previous = "trusted_devices_issuing_purpose_check"
	const replacement = "mfa_trusted_device_issuing_purpose_v2"
	const retainedConstraints = `SELECT jsonb_agg(jsonb_build_object('name',conname,'definition',pg_get_constraintdef(oid),'validated',convalidated) ORDER BY conname)::text
FROM pg_catalog.pg_constraint WHERE conrelid='identity_mfa.trusted_devices'::regclass AND conname NOT IN('trusted_devices_issuing_purpose_check','mfa_trusted_device_issuing_purpose_v2')`
	snapshotConstraints := func() string {
		t.Helper()
		var snapshot string
		if err := f.pool.Raw().QueryRow(f.ctx, retainedConstraints).Scan(&snapshot); err != nil {
			t.Fatal(err)
		}
		return snapshot
	}
	beforeConstraints := snapshotConstraints()
	probePurpose := func(purpose, deniedBy string) {
		t.Helper()
		id, err := identity.NewCommandID()
		if err != nil {
			t.Fatal(err)
		}
		command := f.command(t, "tenant-a", purpose)
		digest := sha256.Sum256([]byte(id))
		tx, err := f.pool.Raw().Begin(f.ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback(f.ctx)
		const insert = `INSERT INTO identity_mfa.trusted_devices(
tenant_id,user_id,device_id,deployment,state,version,digest_version,digest,issued_at,expires_at,
factor_id,enrollment_version,factor_authority_version,issuing_command_id,issuing_purpose,
primary_command_id,continuation_id,continuation_scope_digest,continuation_version,
session_schema,session_id,session_version,family_id,family_version,session_digest_version,session_digest,session_authority)
SELECT tenant_id,user_id,$1,deployment,'active',1,digest_version,$2,issued_at,expires_at,
factor_id,enrollment_version,factor_authority_version,$3,$4,
primary_command_id,continuation_id,continuation_scope_digest,continuation_version,
session_schema,session_id,session_version,family_id,family_version,session_digest_version,session_digest,session_authority
FROM identity_mfa.trusted_devices WHERE device_id=$5`
		tag, err := tx.Exec(f.ctx, insert, string(id), digest[:], command, purpose, active)
		if deniedBy != "" {
			requireTrustedDeviceRevokeStorageError(t, err, "23514", deniedBy)
			return
		}
		if err != nil || tag.RowsAffected() != 1 {
			t.Fatal("native device issuance purpose rejected", purpose, err)
		}
	}

	probePurpose("identity.mfa.totp-verify", "")
	probePurpose("identity.mfa.trusted-device-use", previous)
	probePurpose("identity.mfa.trusted-device-use.extra", previous)
	probePurpose("identity.mfa.trusted-device-revoke", previous)
	db := stdlib.OpenDB(*f.pool.Raw().Config().ConnConfig)
	defer db.Close()
	backend, err := migrationdb.New(db)
	if err != nil {
		t.Fatal(err)
	}
	history, err := (TrustedDeviceUseMigrationSource{Version: 1}).Load(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	apply := func(steps []migrations.Migration) {
		t.Helper()
		runner, err := migrations.NewRunner(trustedDeviceUseMigrationFixtureSource(steps), backend)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := runner.Up(f.ctx); err != nil {
			t.Fatal("apply native trusted-device-use history", err)
		}
	}
	for stage, step := range history {
		apply(history[:stage+1])
		var validated bool
		if err := f.pool.Raw().QueryRow(f.ctx, `SELECT convalidated FROM pg_catalog.pg_constraint WHERE conrelid='identity_mfa.trusted_devices'::regclass AND conname=$1`, replacement).Scan(&validated); err != nil || validated != (stage > 0) {
			t.Fatal("purpose validation did not stay in its separate stage", stage, err)
		}
		var oldChecks int
		wantOldChecks := 1
		if stage == 2 {
			wantOldChecks = 0
		}
		if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*) FROM pg_catalog.pg_constraint WHERE conrelid='identity_mfa.trusted_devices'::regclass AND conname=$1`, previous).Scan(&oldChecks); err != nil || oldChecks != wantOldChecks {
			t.Fatal("original purpose check was not retained until cutover", stage, err)
		}
		var recordedName, recordedChecksum string
		if err := f.pool.Raw().QueryRow(f.ctx, `SELECT name,checksum FROM public.migrations WHERE version=$1 AND NOT dirty AND finished_at IS NOT NULL`, int64(stage+1)).Scan(&recordedName, &recordedChecksum); err != nil || recordedName != step.Name() || recordedChecksum != step.Checksum().String() {
			t.Fatal("native catalog version did not record the exact applied stage", stage+1, err)
		}
		probePurpose("identity.mfa.totp-verify", "")
		if stage < 2 {
			probePurpose("identity.mfa.trusted-device-use", previous)
		} else {
			probePurpose("identity.mfa.trusted-device-use", "")
		}
		probePurpose("identity.mfa.trusted-device-use.extra", replacement)
		probePurpose("identity.mfa.trusted-device-revoke", replacement)
		if snapshotRows() != beforeRows || snapshotConstraints() != beforeConstraints {
			t.Fatal("purpose migration changed retained device rows or unrelated native constraints")
		}
	}
	apply(history)
	var versions []int64
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT array_agg(version ORDER BY version) FROM public.migrations WHERE NOT dirty`).Scan(&versions); err != nil || !reflect.DeepEqual(versions, []int64{1, 2, 3}) {
		t.Fatal("runner replay changed the actual three-version catalog history", versions, err)
	}
	_, err = f.pool.Raw().Exec(f.ctx, `UPDATE identity_mfa.trusted_devices SET issuing_purpose='identity.mfa.trusted-device-use' WHERE device_id=$1`, active)
	requireTrustedDeviceRevokeStorageError(t, err, "23514", "mfa_trusted_device_identity")
	_, err = f.pool.Raw().Exec(f.ctx, `UPDATE identity_mfa.trusted_devices SET state='active',version=version+1 WHERE device_id=$1`, revoked)
	requireTrustedDeviceRevokeStorageError(t, err, "23514", "mfa_trusted_device_terminal")
}

type trustedDeviceUseMigrationFixtureSource []migrations.Migration

func (s trustedDeviceUseMigrationFixtureSource) Load(context.Context) ([]migrations.Migration, error) {
	return append([]migrations.Migration(nil), s...), nil
}
