//go:build integration

package mfapostgres

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"reflect"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v3"
	migrations "github.com/faustbrian/go-migrations/v3"
)

func userAnonymizeOTPVerificationHistory() migrations.Source {
	return UserAnonymizeOTPVerificationErasureMigrationSource{Base: userAnonymizeOTPFactorHistory(), Version: 18}
}

// Native OTP storage and independently signed synthetic originals expose the
// material/history boundary without fabricating committed kernel admission.
func TestUserAnonymizeOTPVerificationTerminalMaterialAbsence(t *testing.T) {
	f := newSSOOIDCJITFactorMigrationFixture(t, userAnonymizeOTPVerificationHistory())
	user, signup := f.prepare(t, "identity.password.signup")
	id := insertUserAnonymizeOTPVerification(t, f, user, signup, "identity.mfa.factor-update")
	tx, err := f.pool.Raw().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(context.Background())
	if _, err := tx.Exec(f.ctx, `UPDATE identity_mfa.otp_factor_verifications SET record=NULL WHERE proof_id=$1`, id); err != nil {
		t.Fatal("terminal OTP signed material absence must preserve the native issuance row", err)
	}
	if err := tx.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	source, err := NewOTPFactorVerificationSource(f.pool, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := source.Reauthentication(f.ctx, auth.ProofID(id)); !errors.Is(err, auth.ErrInvalidProof) || !reflect.DeepEqual(got, auth.SignedReauthenticationRecord{}) {
		t.Fatal("fresh OTP source returned disposed material or treated absence as corruption", err)
	}
	for _, mutation := range []string{
		`UPDATE identity_mfa.otp_factor_verifications SET record=decode('01','hex') WHERE proof_id=$1`,
		`UPDATE identity_mfa.otp_factor_verifications SET enrollment_version=3 WHERE proof_id=$1`,
		`DELETE FROM identity_mfa.otp_factor_verifications WHERE proof_id=$1`,
	} {
		if _, err := f.pool.Raw().Exec(f.ctx, mutation, id); err == nil {
			t.Fatal("disposed OTP material or native history could be changed")
		}
	}
}

func insertUserAnonymizeOTPVerification(t *testing.T, f *ssoOIDCJITFactorMigrationFixture, user string, signup []byte, action string) string {
	t.Helper()
	command := insertUserAnonymizeTOTPVerificationJournal(t, f, "identity.mfa.otp-verify")
	id := base64.RawURLEncoding.EncodeToString(command)
	enrollment := insertUserAnonymizeTOTPVerificationJournal(t, f, "identity.mfa.enable")
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO identity_mfa.factor_authorities(tenant_id,user_id,version,active_factors,initialized_command_id,initialized_purpose)
 VALUES('tenant-a',$1,7,0,$2,'identity.password.signup') ON CONFLICT DO NOTHING`, user, signup); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO identity_mfa.otp_factors
 (tenant_id,user_id,factor_id,state,enrollment_version,row_version,channel,label,created_command_id,created_purpose,created_at,enrollment_expires_at)
 VALUES('tenant-a',$1,$3,3,2,1,'email','synthetic label',$2,'identity.mfa.enable',
 '2026-01-01T00:00:00Z'::timestamptz,'2026-01-01T00:05:00Z'::timestamptz)`, user, enrollment, id); err != nil {
		t.Fatal(err)
	}
	r := otpFactorVerificationFixture(t)
	r.Original.Proof.Proof.ID, r.Original.Proof.Proof.Subject = auth.ProofID(id), user
	r.Original.Proof.Proof.Purpose, r.Original.Proof.Action = auth.Purpose(action), action
	r.Original.CredentialID, r.FactorAuthorityVersion = id, 7
	frame, err := r.Original.SigningBytes()
	if err != nil {
		t.Fatal(err)
	}
	defer clear(frame)
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{42}, ed25519.SeedSize))
	defer clear(key)
	r.Original.Signature = ed25519.Sign(key, frame)
	wire, err := encodeOTPFactorVerificationRecord(r)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(wire)
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO identity_mfa.otp_factor_verifications
 (proof_id,tenant_id,user_id,factor_id,enrollment_version,factor_authority_version,command_id,purpose,record)
 VALUES($1,'tenant-a',$2,$1,2,7,$3,'identity.mfa.otp-verify',$4)`, id, user, command, wire); err != nil {
		t.Fatal(err)
	}
	return id
}
