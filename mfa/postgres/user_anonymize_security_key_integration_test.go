//go:build integration

package mfapostgres

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"testing"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

// This storage seam borrows a real transaction over native migrations. It does
// not prove kernel consumer admission; the Reference journey invokes the public
// page owner after genuine committed anonymization admission.
func TestUserAnonymizeSecurityKeyPagePostgres(t *testing.T) {
	signer, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	f := newSecurityKeyEnrollmentFixture(t)
	f.signin(t, signer, []byte("anonymized-security-key"), []string{"security-key"})
	var confirmed string
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT factor_id FROM identity_mfa.security_key_factors WHERE tenant_id='tenant-a' AND user_id='user-a'`).Scan(&confirmed); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		factor, err := identity.NewCommandID()
		if err != nil {
			t.Fatal(err)
		}
		command, err := identity.NewCommandID()
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := base64.RawURLEncoding.DecodeString(string(command))
		if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 VALUES($1,'tenant-a','identity.mfa.security-key-register-options',decode(repeat('01',32),'hex'),1,decode('01','hex'))`, raw); err != nil {
			t.Fatal(err)
		}
		if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO identity.commands(command_id,tenant_id,purpose) VALUES($1,'tenant-a','identity.mfa.security-key-register-options')`, raw); err != nil {
			t.Fatal(err)
		}
		if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO identity_mfa.security_key_enrollments(tenant_id,user_id,factor_id,row_version,authority_version,rp_id,origin,rp_version,user_handle,created_command_id,created_purpose,created_at,expires_at)
SELECT tenant_id,user_id,$2,row_version,authority_version,rp_id,origin,rp_version,user_handle,$3,created_purpose,clock_timestamp(),clock_timestamp()+interval '5 minutes'
 FROM identity_mfa.security_key_enrollments WHERE tenant_id='tenant-a' AND factor_id=$1`, confirmed, string(factor), raw); err != nil {
			t.Fatal("seed pending security key", err)
		}
	}
	var beforeVersion, beforeActive int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT version,active_factors FROM identity_mfa.factor_authorities WHERE tenant_id='tenant-a' AND user_id='user-a'`).Scan(&beforeVersion, &beforeActive); err != nil || beforeActive != 1 {
		t.Fatal("fixture did not confirm one active security key", beforeActive, err)
	}
	tx, err := f.pool.Raw().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	scope := kernel.UserAnonymizeCascadeScope{TenantID: "tenant-a", UserID: "user-a"}
	residual := func() bool {
		t.Helper()
		var remaining bool
		if err := tx.QueryRow(f.ctx, `SELECT `+userAnonymizeMFAResidualSecurityKeySQL, "tenant-a", "user-a").Scan(&remaining); err != nil {
			t.Fatal(err)
		}
		return remaining
	}
	if !residual() {
		t.Fatal("residual check missed retained security-key mappings")
	}
	if installed, err := userAnonymizeSecurityKeyInstalled(f.ctx, tx); err != nil || !installed {
		t.Fatal("installed security-key storage was not detected", installed, err)
	}
	result, err := eraseUserAnonymizeSecurityKeyPage(f.ctx, tx, scope, UserAnonymizeSecurityKeyPage{Limit: 1})
	if err != nil || result.Held || result.More || result.Erased != 1 {
		t.Fatal("security-key page did not remove the confirmed mapping", result, err)
	}
	var factors, enrollments, references, version, active int
	if err := tx.QueryRow(f.ctx, `SELECT (SELECT count(*) FROM identity_mfa.security_key_factors),(SELECT count(*) FROM identity_mfa.security_key_enrollments),
 (SELECT count(*) FROM identity_mfa.factor_references WHERE method='security-key'),a.version,a.active_factors
 FROM identity_mfa.factor_authorities a WHERE a.tenant_id='tenant-a' AND a.user_id='user-a'`).Scan(&factors, &enrollments, &references, &version, &active); err != nil {
		t.Fatal(err)
	}
	if factors != 0 || enrollments != 0 || references != 3 || version != beforeVersion+1 || active != 0 {
		t.Fatal("security-key erasure did not remove mappings with exact authority accounting", factors, enrollments, references, version, active)
	}
	if residual() {
		t.Fatal("residual check still reported removed security-key mappings")
	}
	replay, err := eraseUserAnonymizeSecurityKeyPage(f.ctx, tx, scope, UserAnonymizeSecurityKeyPage{Limit: 1})
	if err != nil || replay.Erased != 0 || replay.More {
		t.Fatal("security-key replay changed already-erased state", replay, err)
	}
	if err := tx.QueryRow(f.ctx, `SELECT version FROM identity_mfa.factor_authorities WHERE tenant_id='tenant-a' AND user_id='user-a'`).Scan(&version); err != nil || version != beforeVersion+1 {
		t.Fatal("empty security-key replay advanced the factor generation", version, err)
	}
	storage, err := readUserAnonymizeMFAStorage(f.ctx, tx)
	if err != nil || !storage.securityKeys {
		t.Fatal("storage probe missed installed security keys", err)
	}
	sql, err := storage.residualSQL()
	if err != nil {
		t.Fatal(err)
	}
	var remaining bool
	if err := tx.QueryRow(f.ctx, sql, "tenant-a", "user-a").Scan(&remaining); err != nil {
		t.Fatal("composed residual check does not run on installed storage", err)
	}
}
