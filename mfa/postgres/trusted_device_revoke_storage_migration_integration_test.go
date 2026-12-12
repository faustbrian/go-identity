//go:build integration

package mfapostgres

import (
	"context"
	"crypto/sha256"
	"errors"
	"reflect"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5/pgconn"
)

// These tests apply native history to an owned database. Structural command,
// factor and session references are fixtures, not a revocation action or login.
func TestTrustedDeviceRevokeStorageMigrationPopulatedHistoryPostgres(t *testing.T) {
	f := newTrustedDeviceRevokeStorageFixture(t)
	f.insertDevice(t, "active", "deployment-a")
	f.insertDevice(t, "active", "deployment-b")
	f.insertDevice(t, "revoked", "deployment-a")
	before := f.originalRows(t)
	var factorBefore string
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT to_jsonb(a)::text FROM identity_mfa.factor_authorities a WHERE tenant_id='tenant-a' AND user_id='storage-owner'`).Scan(&factorBefore); err != nil {
		t.Fatal(err)
	}
	for i, step := range f.suffix(t) {
		f.apply(t, step)
		if !reflect.DeepEqual(f.originalRows(t), before) {
			t.Fatal("revocation schema changed retained original device rows")
		}
		var total, validated int
		if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*),count(*) FILTER(WHERE convalidated) FROM pg_constraint WHERE conrelid='identity_mfa.trusted_devices'::regclass AND conname IN('mfa_trusted_device_revocation_attribution','mfa_trusted_device_revocation_command')`).Scan(&total, &validated); err != nil || total != 2 || i == 0 && validated != 0 || i > 0 && validated != 2 {
			t.Fatal("populated CHECK and command FK did not retain separate validation", i, err)
		}
		var active, tombstone bool
		if err := f.pool.Raw().QueryRow(f.ctx, `SELECT to_regclass('identity_mfa.mfa_trusted_device_active_scope') IS NOT NULL,to_regclass('identity_mfa.mfa_trusted_device_revoked_command_scope') IS NOT NULL`).Scan(&active, &tombstone); err != nil || active != (i >= 2) || tombstone != (i >= 3) {
			t.Fatal("bounded scope indexes did not remain separate concurrent stages", i, err)
		}
	}
	var validIndexes, authorityRows, attributedRows int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*) FROM pg_index WHERE indexrelid IN('identity_mfa.mfa_trusted_device_active_scope'::regclass,'identity_mfa.mfa_trusted_device_revoked_command_scope'::regclass) AND indisvalid AND indisready`).Scan(&validIndexes); err != nil || validIndexes != 2 {
		t.Fatal("concurrent scope indexes are not valid and ready", err)
	}
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*) FROM identity_mfa.trusted_device_revocation_authorities`).Scan(&authorityRows); err != nil || authorityRows != 0 {
		t.Fatal("migration inferred revocation authority for old records", err)
	}
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*) FROM identity_mfa.trusted_devices WHERE num_nonnulls(revoked_command_id,revoked_purpose,revoked_at,revocation_authority_version)<>0`).Scan(&attributedRows); err != nil || attributedRows != 0 {
		t.Fatal("migration invented original explicit attribution", err)
	}
	var factorAfter string
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT to_jsonb(a)::text FROM identity_mfa.factor_authorities a WHERE tenant_id='tenant-a' AND user_id='storage-owner'`).Scan(&factorAfter); err != nil || factorAfter != factorBefore {
		t.Fatal("device revocation schema changed factor authority", err)
	}
}

func TestTrustedDeviceRevokeStorageMigrationRejectsInvalidTombstonesPostgres(t *testing.T) {
	f := newTrustedDeviceRevokeStorageFixture(t)
	device := f.insertDevice(t, "active", "deployment-a")
	for _, step := range f.suffix(t) {
		f.apply(t, step)
	}
	exact := f.command(t, "tenant-a", "identity.mfa.trusted-device-revoke")
	wrongPurpose := f.command(t, "tenant-a", "identity.mfa.disable")
	wrongTenant := f.command(t, "tenant-b", "identity.mfa.trusted-device-revoke")
	for _, invalid := range []struct {
		name, assignments, code, constraint string
		command                             []byte
	}{
		{"partial", "state='revoked',version=2,revoked_command_id=$2", "23514", "mfa_trusted_device_revocation_attribution", exact},
		{"active", "revoked_command_id=$2,revoked_purpose='identity.mfa.trusted-device-revoke',revoked_at=clock_timestamp(),revocation_authority_version=1", "23514", "mfa_trusted_device_revocation_attribution", exact},
		{"wrong-purpose", "state='revoked',version=2,revoked_command_id=$2,revoked_purpose='identity.mfa.disable',revoked_at=clock_timestamp(),revocation_authority_version=1", "23514", "mfa_trusted_device_revocation_attribution", exact},
		{"sibling-command", "state='revoked',version=2,revoked_command_id=$2,revoked_purpose='identity.mfa.trusted-device-revoke',revoked_at=clock_timestamp(),revocation_authority_version=1", "23503", "mfa_trusted_device_revocation_command", wrongPurpose},
		{"foreign-command", "state='revoked',version=2,revoked_command_id=$2,revoked_purpose='identity.mfa.trusted-device-revoke',revoked_at=clock_timestamp(),revocation_authority_version=1", "23503", "mfa_trusted_device_revocation_command", wrongTenant},
		{"short-command", "state='revoked',version=2,revoked_command_id=$2,revoked_purpose='identity.mfa.trusted-device-revoke',revoked_at=clock_timestamp(),revocation_authority_version=1", "23514", "mfa_trusted_device_revocation_attribution", []byte{1}},
		{"zero-command", "state='revoked',version=2,revoked_command_id=$2,revoked_purpose='identity.mfa.trusted-device-revoke',revoked_at=clock_timestamp(),revocation_authority_version=1", "23514", "mfa_trusted_device_revocation_attribution", make([]byte, 16)},
		{"before-issuance", "state='revoked',version=2,revoked_command_id=$2,revoked_purpose='identity.mfa.trusted-device-revoke',revoked_at=issued_at-interval '1 second',revocation_authority_version=1", "23514", "mfa_trusted_device_revocation_attribution", exact},
		{"infinite-time", "state='revoked',version=2,revoked_command_id=$2,revoked_purpose='identity.mfa.trusted-device-revoke',revoked_at='infinity',revocation_authority_version=1", "23514", "mfa_trusted_device_revocation_attribution", exact},
		{"unchanged-version", "state='revoked',revoked_command_id=$2,revoked_purpose='identity.mfa.trusted-device-revoke',revoked_at=clock_timestamp(),revocation_authority_version=1", "23514", "mfa_trusted_device_transition", exact},
	} {
		t.Run(invalid.name, func(t *testing.T) {
			_, err := f.pool.Raw().Exec(f.ctx, "UPDATE identity_mfa.trusted_devices SET "+invalid.assignments+" WHERE device_id=$1", device, invalid.command)
			requireTrustedDeviceRevokeStorageError(t, err, invalid.code, invalid.constraint)
		})
	}
	for _, version := range []string{"0", "-1", "1.5", "18446744073709551616"} {
		_, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO identity_mfa.trusted_device_revocation_authorities(tenant_id,user_id,version) VALUES('tenant-a','storage-owner',$1::numeric)`, version)
		var pg *pgconn.PgError
		if !errors.As(err, &pg) || pg.Code != "23514" {
			t.Fatal("invalid revocation authority generation persisted", version, err)
		}
	}
	for _, assignments := range []string{
		"tenant_id='tenant-b'", "user_id='other-owner'", "device_id='AAAAAAAAAAAAAAAAAAAAAQ'", "deployment='deployment-b'",
		"digest_version=2", "digest=decode(repeat('03',32),'hex')", "issued_at=issued_at-interval '1 second'", "expires_at=expires_at-interval '1 second'",
		"factor_id='AAAAAAAAAAAAAAAAAAAAAQ'", "enrollment_version=2", "factor_authority_version=2",
		"issuing_command_id=decode(repeat('03',16),'hex')", "issuing_purpose='identity.mfa.disable'", "primary_command_id='AAAAAAAAAAAAAAAAAAAAAQ'",
		"continuation_id='AAAAAAAAAAAAAAAAAAAAAQ'", "continuation_scope_digest=decode(repeat('03',32),'hex')", "continuation_version=2",
		"session_schema='other_schema'", "session_id='other-session'", "session_version=2", "family_id='other-family'",
		"family_version=2", "session_digest_version=2", "session_digest=decode(repeat('03',32),'hex')", `session_authority='{"changed":true}'::jsonb`,
	} {
		_, err := f.pool.Raw().Exec(f.ctx, "UPDATE identity_mfa.trusted_devices SET "+assignments+" WHERE device_id=$1", device)
		requireTrustedDeviceRevokeStorageError(t, err, "23514", "mfa_trusted_device_identity")
	}
}

func TestTrustedDeviceRevokeStorageMigrationRetainsExactTerminalRecoveryPostgres(t *testing.T) {
	f := newTrustedDeviceRevokeStorageFixture(t)
	first := f.insertDevice(t, "active", "deployment-a")
	second := f.insertDevice(t, "active", "deployment-b")
	legacy := f.insertDevice(t, "revoked", "deployment-a")
	for _, step := range f.suffix(t) {
		f.apply(t, step)
	}
	command := f.command(t, "tenant-a", "identity.mfa.trusted-device-revoke")
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO identity_mfa.trusted_device_revocation_authorities(tenant_id,user_id,version) VALUES('tenant-a','storage-owner',1)`); err != nil {
		t.Fatal(err)
	}
	const revoke = `UPDATE identity_mfa.trusted_devices SET state='revoked',version=version+1,revoked_command_id=$1,revoked_purpose='identity.mfa.trusted-device-revoke',revoked_at=clock_timestamp(),revocation_authority_version=1 WHERE tenant_id='tenant-a' AND user_id='storage-owner' AND state='active'`
	if result, err := f.pool.Raw().Exec(f.ctx, revoke, command); err != nil || result.RowsAffected() != 2 {
		t.Fatal("explicit native command did not retain both deployment scopes", err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE identity_mfa.trusted_device_revocation_authorities SET version=2 WHERE tenant_id='tenant-a' AND user_id='storage-owner'`); err != nil {
		t.Fatal(err)
	}
	rows, err := f.pool.Raw().Query(f.ctx, `SELECT device_id FROM identity_mfa.trusted_devices WHERE tenant_id='tenant-a' AND user_id='storage-owner' AND state='revoked' AND revoked_command_id=$1 ORDER BY device_id`, command)
	if err != nil {
		t.Fatal(err)
	}
	var recovered []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			t.Fatal(err)
		}
		recovered = append(recovered, id)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if len(recovered) != 2 || !((recovered[0] == first && recovered[1] == second) || (recovered[0] == second && recovered[1] == first)) {
		t.Fatal("historical command recovery used current authority or invented legacy attribution")
	}
	for _, assignments := range []string{
		"state='active',version=3", "revoked_command_id=NULL,revoked_purpose=NULL,revoked_at=NULL,revocation_authority_version=NULL",
		"revocation_authority_version=2", "revoked_at=revoked_at+interval '1 second'", "version=3",
	} {
		_, err := f.pool.Raw().Exec(f.ctx, "UPDATE identity_mfa.trusted_devices SET "+assignments+" WHERE device_id=$1", first)
		requireTrustedDeviceRevokeStorageError(t, err, "23514", "mfa_trusted_device_terminal")
	}
	_, err = f.pool.Raw().Exec(f.ctx, `UPDATE identity_mfa.trusted_devices SET revoked_command_id=$2,revoked_purpose='identity.mfa.trusted-device-revoke',revoked_at=clock_timestamp(),revocation_authority_version=1 WHERE device_id=$1`, legacy, command)
	requireTrustedDeviceRevokeStorageError(t, err, "23514", "mfa_trusted_device_terminal")
}

type trustedDeviceRevokeStorageFixture struct {
	ctx    context.Context
	pool   *database.Pool
	factor string
}

func newTrustedDeviceRevokeStorageFixture(t *testing.T) *trustedDeviceRevokeStorageFixture {
	t.Helper()
	// The shared factor fixture registers cleanup using this context. Keep it
	// alive until its later-registered row and pool cleanups have completed.
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)
	_, pool, _ := newOAuthSigninFactorStore(t)
	native, err := (TOTPFactorMigrationSource{Base: MigrationSource{Version: 1}, Version: 2}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Raw().Exec(ctx, native[1].UpSQL()); err != nil {
		t.Fatal("install actual native factor history", err)
	}
	seedForeignPasskeyChallengeFactor(t, ctx, pool, "tenant-a", "storage-owner", time.Now().UTC().Truncate(time.Microsecond))
	f := &trustedDeviceRevokeStorageFixture{ctx: ctx, pool: pool}
	if err := pool.Raw().QueryRow(ctx, `SELECT factor_id FROM identity_mfa.totp_factors WHERE tenant_id='tenant-a' AND user_id='storage-owner'`).Scan(&f.factor); err != nil {
		t.Fatal(err)
	}
	issuance, err := (TrustedDeviceIssueMigrationSource{Version: 10}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	f.apply(t, issuance[0])
	t.Cleanup(func() {
		if _, err := pool.Raw().Exec(ctx, `DELETE FROM identity_mfa.trusted_devices WHERE tenant_id='tenant-a' AND user_id='storage-owner'`); err != nil {
			t.Error("remove task-owned issuance fixtures before factor cleanup", err)
		}
	})
	return f
}

func (f *trustedDeviceRevokeStorageFixture) suffix(t *testing.T) []migrations.Migration {
	t.Helper()
	history, err := (TrustedDeviceRevokeStorageMigrationSource{
		Base:    TrustedDeviceIssueMigrationSource{Version: 10},
		Version: 11, ValidationVersion: 12, ActiveIndexVersion: 13, TombstoneIndexVersion: 14,
	}).Load(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	return history[1:]
}

func (f *trustedDeviceRevokeStorageFixture) apply(t *testing.T, step migrations.Migration) {
	t.Helper()
	if step.TransactionMode() == migrations.TransactionModeNone {
		if _, err := f.pool.Raw().Exec(f.ctx, step.UpSQL()); err != nil {
			t.Fatal("apply concurrent native scope index", err)
		}
		return
	}
	tx, err := f.pool.Raw().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(f.ctx)
	if _, err := tx.Exec(f.ctx, step.UpSQL()); err != nil {
		t.Fatal("apply actual transactional native migration", err)
	}
	if err := tx.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
}

func (f *trustedDeviceRevokeStorageFixture) command(t *testing.T, tenant, purpose string) []byte {
	t.Helper()
	id, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	raw := mustContinuationCommandBytes(string(id))
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields) VALUES($1,$2,$3,decode(repeat('01',32),'hex'),1,decode('01','hex'))`, raw, tenant, purpose); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO identity.commands(command_id,tenant_id,purpose) VALUES($1,$2,$3)`, raw, tenant, purpose); err != nil {
		t.Fatal(err)
	}
	return raw
}

func (f *trustedDeviceRevokeStorageFixture) insertDevice(t *testing.T, state, deployment string) string {
	t.Helper()
	id, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	command := f.command(t, "tenant-a", "identity.mfa.totp-verify")
	digest := sha256.Sum256([]byte(id))
	const insert = `INSERT INTO identity_mfa.trusted_devices(
tenant_id,user_id,device_id,deployment,state,version,digest_version,digest,issued_at,expires_at,
factor_id,enrollment_version,factor_authority_version,issuing_command_id,issuing_purpose,
primary_command_id,continuation_id,continuation_scope_digest,continuation_version,
session_schema,session_id,session_version,family_id,family_version,session_digest_version,session_digest,session_authority)
VALUES('tenant-a','storage-owner',$1,$2,$3,1,1,$4,clock_timestamp()-interval '1 hour',clock_timestamp()+interval '24 hours',
$5,1,1,$6,'identity.mfa.totp-verify',$1,$1,$4,1,'fixture_session',$1,1,$1,1,1,$4,'{}'::jsonb)`
	if _, err := f.pool.Raw().Exec(f.ctx, insert, string(id), deployment, state, digest[:], f.factor, command); err != nil {
		t.Fatal("insert original native issuance fixture", err)
	}
	return string(id)
}

func (f *trustedDeviceRevokeStorageFixture) originalRows(t *testing.T) []string {
	t.Helper()
	rows, err := f.pool.Raw().Query(f.ctx, `SELECT (to_jsonb(d)-ARRAY['revoked_command_id','revoked_purpose','revoked_at','revocation_authority_version'])::text FROM identity_mfa.trusted_devices d ORDER BY tenant_id,user_id,device_id`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var values []string
	for rows.Next() {
		var value string
		if err := rows.Scan(&value); err != nil {
			t.Fatal(err)
		}
		values = append(values, value)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return values
}

func requireTrustedDeviceRevokeStorageError(t *testing.T, err error, code, constraint string) {
	t.Helper()
	var pg *pgconn.PgError
	if !errors.As(err, &pg) || pg.Code != code || pg.ConstraintName != constraint {
		t.Fatal("expected exact native trusted-device integrity rejection", code, constraint, err)
	}
}
