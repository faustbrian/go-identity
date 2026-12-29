//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	"github.com/faustbrian/go-identity/reference"
	migrations "github.com/faustbrian/go-migrations/v3"
	migrationdb "github.com/faustbrian/go-migrations/v3/postgres"
	webauthn "github.com/faustbrian/go-webauthn"
	"github.com/jackc/pgx/v5/stdlib"
)

// With security keys selected, all-target disable erases every pending
// security key with the account's other factors, but keeps the immutable
// factor references. Pending keys also fill the shared enrollment budget.
func TestReferenceDisableAllWithSecurityKeys(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, securityKeys: true, disable: true, disableAll: true, mfaEnrollment: true, activeStepUp: true, factorRemoval: true}, true)
}

// With security keys selected, the Reference administrative reset of an
// account with a TOTP factor and a confirmed security key erases both and
// revokes the key's credential in the same commit.
func TestReferencePostgresAdminMFAResetWithSecurityKey(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, securityKeys: true, mfaEnrollment: true, passwordMFA: true, adminMFARecoveryIssueGo: true,
	}, true)
}

// With security keys selected, a live pending security key denies email-OTP
// password reset like any other unconfirmed factor.
func TestReferencePostgresEmailOTPPasswordResetDeniedByPendingSecurityKey(t *testing.T) {
	p := &referenceEmailOTPResetFixture{pendingSecurityKey: true}
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, securityKeys: true, emailOTPReset: p}, true)
	if !p.proven {
		t.Fatal("selected reset journey with a pending security key was not reached")
	}
}

// An abandoned security-key enrollment that expired can never activate, so
// it does not hold back email-OTP password reset: the genuine journey
// completes.
func TestReferencePostgresEmailOTPPasswordResetAfterExpiredPendingSecurityKey(t *testing.T) {
	p := &referenceEmailOTPResetFixture{expiredPendingSecurityKey: true}
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, securityKeys: true, emailOTPReset: p}, true)
	if !p.proven {
		t.Fatal("selected reset journey after an expired pending security key was not reached")
	}
}

// A security key that goes pending between the reset request and its
// completion denies the completion.
func TestReferencePostgresEmailOTPPasswordResetCompletionDeniedByPendingSecurityKey(t *testing.T) {
	p := &referenceEmailOTPResetFixture{pendingSecurityKeyAtCompletion: true}
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, securityKeys: true, emailOTPReset: p}, true)
	if !p.proven {
		t.Fatal("selected reset completion with a late pending security key was not reached")
	}
}

// An OTP replacement's pending factor shares the limit of eight with pending
// security keys: eight refuse it, seven leave room for the genuine journey.
func TestReferencePostgresOTPFactorReplacementCountsPendingSecurityKeys(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, securityKeys: true, mfaOTPEnrollment: true, mfaOTPActive: true, mfaOTPManage: true,
		mfaOTPReplacement: func(t *testing.T, ctx context.Context, journey referenceOTPFactorReplacementJourney) {
			management, err := journey.Features.MFAOTPFactorReplacement()
			if err != nil {
				t.Fatal(err)
			}
			confirmation, err := journey.Features.MFAOTPReplacementConfirmation()
			if err != nil {
				t.Fatal(err)
			}
			user := identity.UserID(journey.Request.Caller.Request.Subject.ID)
			seedReferencePendingSecurityKeys(t, ctx, journey.Stores, user, 8)
			probe := journey.Request
			probe.Action, probe.Name = mfa.Replace, ""
			probe.IdempotencyKey, err = identity.NewIdempotencyKey([]byte("otp-replacement-security-key-budget"))
			if err != nil {
				t.Fatal(err)
			}
			denied, err := management.FactorUpdate(ctx, probe)
			if denied.Replacement != nil {
				for _, code := range denied.Replacement.RecoveryMaterial.Codes {
					code.Destroy()
				}
			}
			var pending int
			if countErr := journey.Stores.pool.Raw().QueryRow(ctx, `SELECT count(*) FROM identity_mfa.otp_factors WHERE tenant_id=$1 AND user_id=$2 AND state=1`, otpTenant, string(user)).Scan(&pending); err == nil || denied.Outcome == identity.CommitOutcomeCommitted || denied.Replacement != nil || countErr != nil || pending != 0 {
				t.Fatal("eight pending security keys did not fill the OTP replacement's shared limit", err, countErr, pending)
			}
			expireReferencePendingSecurityKeys(t, ctx, journey.Stores, user, 1)
			proveReferenceOTPFactorReplacement(t, ctx, journey.Stores, journey.Workers, journey.Client, journey.Base, journey.Messages, referenceOTPFactorReplacementWitness{
				Management: management, Confirmation: confirmation, Request: journey.Request,
				Features:      journey.Features,
				SourceCookies: journey.SourceCookies, RecoveryCodeCount: referenceOTPReplacementRecoveryCodes,
			})
		},
	}, true)
}

// The selected security-key factor history builds its subject index
// CONCURRENTLY, so the native runner installs it after Reference's
// transactional histories and before Initialize.
func installReferenceSecurityKeyMFAHistory(t *testing.T, ctx context.Context, f liveStores, stores reference.StoreSet) {
	t.Helper()
	source, err := stores.SecurityKeyMFAMigrations(ctx)
	if err != nil {
		t.Fatal("obtain selected security-key factor history", err)
	}
	history, err := source.Load(ctx)
	if err != nil || len(history) < 4 || history[1].TransactionMode() != migrations.TransactionModeNone {
		t.Fatal("selected security-key history lost its concurrent subject index", err)
	}
	// A selected step-up appends exactly its proof storage at version 54,
	// a selected removal then versions 55 to 57 and a selected disable 58
	// to 60, all transactional.
	if len(history) != 4 && len(history) != 5 && len(history) != 8 && len(history) != 11 {
		t.Fatal("selected security-key history gained unexpected steps", len(history))
	}
	for i, step := range history[4:] {
		if step.Version() != migrations.Version(54+i) || step.TransactionMode() == migrations.TransactionModeNone {
			t.Fatal("selected security-key history gained unexpected steps", step.Version(), step.Name())
		}
	}
	db := stdlib.OpenDBFromPool(f.pool.Raw())
	defer db.Close()
	backend, err := migrationdb.New(db)
	if err != nil {
		t.Fatal(err)
	}
	backend, err = backend.ForNamespace(reference.SecurityKeyMFAMigrationNamespace)
	if err != nil {
		t.Fatal(err)
	}
	runner, err := migrations.NewRunner(source, backend)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := runner.Up(ctx); err != nil {
		t.Fatal("apply native security-key factor history after Reference bootstrap", err)
	}
	records, err := backend.ReadLedger(ctx)
	if err != nil || len(records) != len(history) {
		t.Fatal("native security-key ledger is not complete", err)
	}
}

// seedReferencePendingSecurityKeys stores live pending security keys with
// their creating commands, as the security-key options step leaves them.
func seedReferencePendingSecurityKeys(t *testing.T, ctx context.Context, f liveStores, user identity.UserID, n int) {
	t.Helper()
	for _, statement := range []string{
		`INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
SELECT decode(md5('reference-pending-key-'||$2::text||i),'hex'),$3,'identity.mfa.security-key-register-options',decode(repeat('01',32),'hex'),1,decode('01','hex') FROM generate_series(1,$1) i`,
		`INSERT INTO identity.commands(command_id,tenant_id,purpose) SELECT decode(md5('reference-pending-key-'||$2::text||i),'hex'),$3,'identity.mfa.security-key-register-options' FROM generate_series(1,$1) i`,
		`INSERT INTO identity_mfa.security_key_enrollments(tenant_id,user_id,factor_id,row_version,authority_version,rp_id,origin,rp_version,user_handle,created_command_id,created_purpose,created_at,expires_at)
SELECT $3,$2::text,rtrim(translate(encode(decode(md5('reference-pending-factor-'||$2::text||i),'hex'),'base64'),'+/','-_'),'='),1,1,'example.com','https://login.example.com',1,decode(repeat('04',32),'hex'),decode(md5('reference-pending-key-'||$2::text||i),'hex'),'identity.mfa.security-key-register-options',clock_timestamp(),clock_timestamp()+interval '5 minutes' FROM generate_series(1,$1) i`,
	} {
		if _, err := f.pool.Raw().Exec(ctx, statement, n, string(user), otpTenant); err != nil {
			t.Fatal("seed pending security keys", err)
		}
	}
}

// expireReferencePendingSecurityKeys leaves n pending keys unconfirmed but no
// longer live, so they stop counting toward the budget but still exist.
func expireReferencePendingSecurityKeys(t *testing.T, ctx context.Context, f liveStores, user identity.UserID, n int) {
	t.Helper()
	tag, err := f.pool.Raw().Exec(ctx, `UPDATE identity_mfa.security_key_enrollments SET created_at=clock_timestamp()-interval '10 minutes',expires_at=clock_timestamp()-interval '6 minutes'
WHERE (tenant_id,user_id,factor_id) IN (SELECT tenant_id,user_id,factor_id FROM identity_mfa.security_key_enrollments WHERE tenant_id=$1 AND user_id=$2 ORDER BY factor_id LIMIT $3)`, otpTenant, string(user), n)
	if err != nil || tag.RowsAffected() != int64(n) {
		t.Fatal("expire pending security keys", err)
	}
}

// seedReferenceConfirmedSecurityKey stores one activated security key for the
// user, as security-key activation leaves it: the factor generation advances
// and the key counts as active. It
// returns the key's credential ID.
func seedReferenceConfirmedSecurityKey(t *testing.T, ctx context.Context, f liveStores, user identity.UserID) []byte {
	t.Helper()
	return seedReferenceConfirmedSecurityKeyFor(t, ctx, f, user, "example.com", "https://login.example.com")
}

// seedReferenceConfirmedSecurityKeyFor seeds the confirmed key under rpID.
func seedReferenceConfirmedSecurityKeyFor(t *testing.T, ctx context.Context, f liveStores, user identity.UserID, rpID, origin string) []byte {
	t.Helper()
	return seedReferenceConfirmedSecurityKeyWith(t, ctx, f, user, rpID, origin, []byte{0xa5, 0x01, 0x02, 0x03, 0x26})
}

// referenceSecurityKeyHandle is the user handle the seeded key carries.
func referenceSecurityKeyHandle(user identity.UserID) []byte {
	handle := bytes.Repeat([]byte{9}, 32)
	copy(handle, []byte(user))
	return handle
}

// seedReferenceConfirmedSecurityKeyWith seeds the confirmed key under rpID
// with the given COSE public key.
func seedReferenceConfirmedSecurityKeyWith(t *testing.T, ctx context.Context, f liveStores, user identity.UserID, rpID, origin string, publicKey []byte) []byte {
	t.Helper()
	command := func(purpose string) (identity.CommandID, []byte) {
		t.Helper()
		id, err := identity.NewCommandID()
		if err != nil {
			t.Fatal(err)
		}
		raw, err := base64.RawURLEncoding.DecodeString(string(id))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.pool.Raw().Exec(ctx, `INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields) VALUES($1,$2,$3,decode(repeat('01',32),'hex'),1,decode('01','hex'))`, raw, otpTenant, purpose); err != nil {
			t.Fatal(err)
		}
		if _, err := f.pool.Raw().Exec(ctx, `INSERT INTO identity.commands(command_id,tenant_id,purpose) VALUES($1,$2,$3)`, raw, otpTenant, purpose); err != nil {
			t.Fatal(err)
		}
		return id, raw
	}
	created, createdRaw := command("identity.mfa.security-key-register-options")
	activated, activatedRaw := command("identity.mfa.security-key-register-verify")
	factorID, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	factor := string(factorID)
	handle := referenceSecurityKeyHandle(user)
	credentialID := []byte("reference-security-key-" + factor[:8])
	record, err := json.Marshal(webauthn.Credential{TenantID: otpTenant, UserID: user, RPID: rpID, ID: credentialID, UserHandle: handle, PublicKey: publicKey, Algorithm: -7, Counter: 1, Version: 1})
	if err != nil {
		t.Fatal(err)
	}
	ceremony, err := json.Marshal(map[string]any{"Intent": map[string]any{"Kind": "create", "RPID": rpID}})
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO webauthn.relying_parties(rp_id,tenant_id) VALUES($2,$1) ON CONFLICT DO NOTHING`, []any{otpTenant, rpID}},
		{`INSERT INTO webauthn.user_handles(rp_id,user_handle,tenant_id,user_id) VALUES($4,$1,$2,$3)`, []any{handle, otpTenant, string(user), rpID}},
		{`INSERT INTO webauthn.credentials(rp_id,credential_id,tenant_id,user_id,user_handle,version,record) VALUES($6,$1,$2,$3,$4,1,$5::jsonb)`, []any{credentialID, otpTenant, string(user), handle, string(record), rpID}},
		{`INSERT INTO webauthn.effects(command_id,tenant_id,user_id,actor_id,purpose,record_id,fingerprint,ceremony_id,ceremony,before_credential,after_credential) VALUES($1,$2,$3,$3,'identity.mfa.security-key-register-verify',$4,decode(repeat('02',32),'hex'),$5,$6::jsonb,NULL,$7::jsonb)`, []any{string(activated), otpTenant, string(user), factor, string(created), string(ceremony), string(record)}},
		{`INSERT INTO identity_mfa.security_key_enrollments(tenant_id,user_id,factor_id,row_version,authority_version,rp_id,origin,rp_version,user_handle,created_command_id,created_purpose,created_at,expires_at) SELECT $1::text,$2::text,$3::text,1,a.version,$6,$7,1,$4,$5,'identity.mfa.security-key-register-options',clock_timestamp()-interval '10 minutes',clock_timestamp()-interval '6 minutes' FROM identity_mfa.factor_authorities a WHERE a.tenant_id=$1 AND a.user_id=$2`, []any{otpTenant, string(user), factor, handle, createdRaw, rpID, origin}},
		{`INSERT INTO identity_mfa.security_key_factors(tenant_id,user_id,factor_id,row_version,credential_id,authority_before,activation_command_id,activation_purpose,confirmed_at) SELECT $1::text,$2::text,$3::text,2,$4,a.version,$5,'identity.mfa.security-key-register-verify',clock_timestamp()-interval '7 minutes' FROM identity_mfa.factor_authorities a WHERE a.tenant_id=$1 AND a.user_id=$2`, []any{otpTenant, string(user), factor, credentialID, activatedRaw}},
		{`UPDATE identity_mfa.factor_authorities SET version=version+1,active_factors=active_factors+1 WHERE tenant_id=$1 AND user_id=$2`, []any{otpTenant, string(user)}},
	} {
		if tag, err := f.pool.Raw().Exec(ctx, step.sql, step.args...); err != nil || tag.RowsAffected() > 1 {
			t.Fatal("seed confirmed security key", err)
		}
	}
	return credentialID
}

// requireReferenceSecurityKeyReset proves the reset erased the confirmed key
// with the account's other factors and revoked its credential in one commit.
func requireReferenceSecurityKeyReset(t *testing.T, ctx context.Context, f liveStores, user identity.UserID, credentialID []byte, reset identity.CommandID) {
	t.Helper()
	requireReferenceSecurityKeyResetFor(t, ctx, f, user, credentialID, reset, "example.com", 2)
}

// requireReferenceSecurityKeyResetFor checks the reset under relying party
// rpID, where the revoked credential reaches revokedVersion.
func requireReferenceSecurityKeyResetFor(t *testing.T, ctx context.Context, f liveStores, user identity.UserID, credentialID []byte, reset identity.CommandID, rpID string, revokedVersion int) {
	t.Helper()
	var active, confirmed, pending, references, effects, credentialVersion int
	var keyed bool
	if err := f.pool.Raw().QueryRow(ctx, `SELECT a.active_factors,
(SELECT count(*) FROM identity_mfa.security_key_factors WHERE tenant_id=$1 AND user_id=$2),
(SELECT count(*) FROM identity_mfa.security_key_enrollments WHERE tenant_id=$1 AND user_id=$2),
(SELECT count(*) FROM identity_mfa.factor_references WHERE tenant_id=$1 AND user_id=$2 AND method='security-key'),
(SELECT count(*) FROM webauthn.effects WHERE tenant_id=$1 AND user_id=$2 AND purpose='identity.admin.mfa-reset' AND command_id=$4),
(SELECT COALESCE(record->>'PublicKey','')<>'' FROM webauthn.credentials WHERE rp_id=$5 AND credential_id=$3),
(SELECT version::integer FROM webauthn.credentials WHERE rp_id=$5 AND credential_id=$3)
FROM identity_mfa.factor_authorities a WHERE a.tenant_id=$1 AND a.user_id=$2`, otpTenant, string(user), credentialID, string(reset), rpID).Scan(&active, &confirmed, &pending, &references, &effects, &keyed, &credentialVersion); err != nil {
		t.Fatal(err)
	}
	if active != 0 || confirmed != 0 || pending != 0 || references != 1 || effects != 1 || keyed || credentialVersion != revokedVersion {
		t.Fatal("Reference reset did not erase the security key and revoke its credential", active, confirmed, pending, references, effects, keyed, credentialVersion)
	}
}
