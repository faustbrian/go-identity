//go:build integration

package mfapostgres

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
)

// The native-all admin reset effect for a security-key account, at the storage
// level the existing reset oracle uses: this kernel commits the reset command
// only with its approval and cascade participants, so the end-to-end reset is
// proven through session/postgres's real reset execution. Here the selected
// effect locks and erases the confirmed factor and its pending row and returns
// the account to known-empty authority, and a confirmed key without protocol
// revocation denies. The deleted row is what the completion lock requires. Protocol revocation itself is
// proven by go-webauthn's SecurityKeyAdminRemoval tests.
func TestSecurityKeyAdminResetPostgres(t *testing.T) {
	signer, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keyID := []byte("selected-security-key")
	f := newSecurityKeyEnrollmentFixture(t)
	f.signin(t, signer, keyID, []string{"security-key"})
	var installed bool
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT to_regclass('identity_mfa.trusted_devices') IS NOT NULL`).Scan(&installed); err != nil {
		t.Fatal(err)
	}
	if !installed {
		devices, err := (TrustedDeviceIssueMigrationSource{Version: 20}).Load(f.ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.pool.Raw().Exec(f.ctx, devices[0].UpSQL()); err != nil {
			t.Fatal("trusted device history", err)
		}
	}
	intent, err := mfa.NewAdminMFAResetIntent(mfa.AdminMFAResetIntentSpec{TenantID: "tenant-a", UserID: "user-a", AdministratorID: "admin-a", ApproverID: "approver-a", Target: mfa.AllFactors, ExpectedAuthorityVersion: 3, Reason: "lost security key"})
	if err != nil {
		t.Fatal(err)
	}
	id, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	binding := identity.CommandBinding{CommandID: id, TenantID: "tenant-a", UserID: "user-a", ActorID: "admin-a", ActorKind: authorization.SubjectUser, OperationID: "identity.admin.mfa-reset"}
	selected := FactorProfiles{OTP: true, SecurityKeys: true}
	tx, err := f.pool.Raw().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	store := adminMFAResetFactorEffectStore{
		query: func(ctx context.Context, sql string, args ...any) (adminMFAResetEffectRows, error) {
			return tx.Query(ctx, sql, args...)
		},
		exec: func(ctx context.Context, sql string, args ...any) (int64, error) {
			tag, err := tx.Exec(ctx, sql, args...)
			return tag.RowsAffected(), err
		},
	}
	if _, err := lockAdminMFAResetFactorEffectKeys(f.ctx, store, binding, intent, selected, false); !errors.Is(err, identity.ForbiddenError{}) {
		t.Fatal("reset without protocol revocation erased a confirmed key", err)
	}
	if _, err := lockAdminMFAResetFactorEffect(f.ctx, store, binding, intent, FactorProfiles{}); !errors.Is(err, identity.ForbiddenError{}) {
		t.Fatal("unselected reset accepted a security-key account", err)
	}
	effect, err := lockAdminMFAResetFactorEffectKeys(f.ctx, store, binding, intent, selected, true)
	if err != nil || len(effect.securityKeys) != 1 || effect.securityKeys[0].rpID != "example.com" || string(effect.securityKeys[0].credential) != string(keyID) {
		t.Fatal("selected reset did not lock the confirmed security key", err, effect.securityKeys)
	}
	if err := stageAdminMFAResetFactorEffect(f.ctx, store, effect); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	var confirmed, pending, references, active int
	var authority string
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT (SELECT count(*) FROM identity_mfa.security_key_factors),(SELECT count(*) FROM identity_mfa.security_key_enrollments),(SELECT count(*) FROM identity_mfa.factor_references WHERE method='security-key'),a.active_factors,a.version::text
FROM identity_mfa.factor_authorities a WHERE a.tenant_id='tenant-a' AND a.user_id='user-a'`).Scan(&confirmed, &pending, &references, &active, &authority); err != nil {
		t.Fatal(err)
	}
	if confirmed != 0 || pending != 0 || references != 1 || active != 0 || authority != "4" {
		t.Fatal("reset did not erase the security-key factor to known-empty authority", confirmed, pending, references, active, authority)
	}
	// The completion lock requires the deleted confirmed row, so the erased
	// factor can no longer complete sign-in for this account.
	var lockable bool
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT EXISTS(SELECT 1 FROM identity_mfa.security_key_factors WHERE tenant_id='tenant-a' AND credential_id=$1)`, keyID).Scan(&lockable); err != nil || lockable {
		t.Fatal("erased factor still lockable for completion", err)
	}
	// Activation of a fresh key works again on the reset account.
	f.parent.authority = 4
	if _, err := f.begin(t); err != nil {
		t.Fatal("reset account could not enroll a new security key", err, f.parent.lastErr)
	}
}

// A reset that reaches security keys is bounded to the one key an account can
// hold until multi-key enrollment exists, and a one-factor reset of that key
// also erases every unconfirmed pending security key of the account.
func TestSecurityKeyAdminResetScopePostgres(t *testing.T) {
	setup := func(t *testing.T) (*securityKeyEnrollmentFixture, string) {
		t.Helper()
		signer, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		f := newSecurityKeyEnrollmentFixture(t)
		f.signin(t, signer, []byte("selected-security-key"), []string{"security-key"})
		var installed bool
		if err := f.pool.Raw().QueryRow(f.ctx, `SELECT to_regclass('identity_mfa.trusted_devices') IS NOT NULL`).Scan(&installed); err != nil {
			t.Fatal(err)
		}
		if !installed {
			devices, err := (TrustedDeviceIssueMigrationSource{Version: 20}).Load(f.ctx)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := f.pool.Raw().Exec(f.ctx, devices[0].UpSQL()); err != nil {
				t.Fatal("trusted device history", err)
			}
		}
		var factor string
		if err := f.pool.Raw().QueryRow(f.ctx, `SELECT factor_id FROM identity_mfa.security_key_factors WHERE tenant_id='tenant-a' AND user_id='user-a'`).Scan(&factor); err != nil {
			t.Fatal(err)
		}
		return f, factor
	}
	command := func(t *testing.T, f *securityKeyEnrollmentFixture, purpose string) []byte {
		t.Helper()
		id, err := identity.NewCommandID()
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := base64.RawURLEncoding.DecodeString(string(id))
		if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields) VALUES($1,'tenant-a',$2,decode(repeat('01',32),'hex'),1,decode('01','hex'))`, raw, purpose); err != nil {
			t.Fatal(err)
		}
		if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO identity.commands(command_id,tenant_id,purpose) VALUES($1,'tenant-a',$2)`, raw, purpose); err != nil {
			t.Fatal(err)
		}
		return raw
	}
	newFactor := func(t *testing.T) string {
		t.Helper()
		id, err := identity.NewCommandID()
		if err != nil {
			t.Fatal(err)
		}
		return string(id)
	}
	// addPending copies the confirmed key's pending row as another live,
	// unconfirmed security-key enrollment of the same account.
	addPending := func(t *testing.T, f *securityKeyEnrollmentFixture, from string) string {
		t.Helper()
		factor := newFactor(t)
		if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO identity_mfa.security_key_enrollments(tenant_id,user_id,factor_id,row_version,authority_version,rp_id,origin,rp_version,user_handle,created_command_id,created_purpose,created_at,expires_at)
SELECT tenant_id,user_id,$2,row_version,authority_version,rp_id,origin,rp_version,user_handle,$3,created_purpose,clock_timestamp(),clock_timestamp()+interval '5 minutes' FROM identity_mfa.security_key_enrollments WHERE tenant_id='tenant-a' AND factor_id=$1`, from, factor, command(t, f, "identity.mfa.security-key-register-options")); err != nil {
			t.Fatal("seed pending security key", err)
		}
		return factor
	}
	reset := func(t *testing.T, f *securityKeyEnrollmentFixture, target mfa.FactorTarget, factor string) (adminMFAResetFactorEffect, error) {
		t.Helper()
		intent, err := mfa.NewAdminMFAResetIntent(mfa.AdminMFAResetIntentSpec{TenantID: "tenant-a", UserID: "user-a", AdministratorID: "admin-a", ApproverID: "approver-a", Target: target, FactorID: mfa.FactorID(factor), ExpectedAuthorityVersion: 3, Reason: "lost security key"})
		if err != nil {
			t.Fatal(err)
		}
		id, err := identity.NewCommandID()
		if err != nil {
			t.Fatal(err)
		}
		binding := identity.CommandBinding{CommandID: id, TenantID: "tenant-a", UserID: "user-a", ActorID: "admin-a", ActorKind: authorization.SubjectUser, OperationID: "identity.admin.mfa-reset"}
		tx, err := f.pool.Raw().Begin(f.ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(context.Background()) }()
		store := adminMFAResetFactorEffectStore{
			query: func(ctx context.Context, sql string, args ...any) (adminMFAResetEffectRows, error) {
				return tx.Query(ctx, sql, args...)
			},
			exec: func(ctx context.Context, sql string, args ...any) (int64, error) {
				tag, err := tx.Exec(ctx, sql, args...)
				return tag.RowsAffected(), err
			},
		}
		effect, err := lockAdminMFAResetFactorEffectKeys(f.ctx, store, binding, intent, FactorProfiles{OTP: true, SecurityKeys: true}, true)
		if err != nil {
			return effect, err
		}
		if err := stageAdminMFAResetFactorEffect(f.ctx, store, effect); err != nil {
			t.Fatal(err)
		}
		if err := tx.Commit(f.ctx); err != nil {
			t.Fatal(err)
		}
		return effect, nil
	}
	count := func(t *testing.T, f *securityKeyEnrollmentFixture) (confirmed, pending, references, active int) {
		t.Helper()
		if err := f.pool.Raw().QueryRow(f.ctx, `SELECT (SELECT count(*) FROM identity_mfa.security_key_factors),(SELECT count(*) FROM identity_mfa.security_key_enrollments),(SELECT count(*) FROM identity_mfa.factor_references WHERE method='security-key'),a.active_factors
FROM identity_mfa.factor_authorities a WHERE a.tenant_id='tenant-a' AND a.user_id='user-a'`).Scan(&confirmed, &pending, &references, &active); err != nil {
			t.Fatal(err)
		}
		return confirmed, pending, references, active
	}
	t.Run("two-confirmed-keys-refused", func(t *testing.T) {
		f, first := setup(t)
		second := addPending(t, f, first)
		if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO identity_mfa.security_key_factors(tenant_id,user_id,factor_id,row_version,credential_id,authority_before,activation_command_id,activation_purpose,confirmed_at)
SELECT tenant_id,user_id,$2,row_version,'second-security-key'::bytea,authority_before,$3,activation_purpose,confirmed_at FROM identity_mfa.security_key_factors WHERE tenant_id='tenant-a' AND factor_id=$1`, first, second, command(t, f, "identity.mfa.security-key-register-verify")); err != nil {
			t.Fatal("seed second confirmed security key", err)
		}
		_, err := reset(t, f, mfa.AllFactors, "")
		if !errors.Is(err, ErrAdminMFAResetSecurityKeyLimit) || !errors.Is(err, identity.ForbiddenError{}) {
			t.Fatal("reset of two confirmed security keys was not refused explicitly", err)
		}
		if confirmed, pending, references, _ := count(t, f); confirmed != 2 || pending != 2 || references != 2 {
			t.Fatal("refused reset changed security-key rows", confirmed, pending, references)
		}
	})
	t.Run("one-factor-reset-erases-pending-keys", func(t *testing.T) {
		f, factor := setup(t)
		addPending(t, f, factor)
		addPending(t, f, factor)
		effect, err := reset(t, f, mfa.OneFactor, factor)
		if err != nil || len(effect.securityKeys) != 1 || !effect.erasePendingSecurityKeys {
			t.Fatal("one-factor security-key reset was not selected", err)
		}
		if confirmed, pending, references, active := count(t, f); confirmed != 0 || pending != 0 || references != 3 || active != 0 {
			t.Fatal("one-factor reset kept a security key or dropped a reference", confirmed, pending, references, active)
		}
	})
}
