//go:build integration

package postgres

import (
	"encoding/base64"
	"testing"

	migrations "github.com/faustbrian/go-migrations/v3"
)

func TestUserAnonymizeOTPEnrollmentOutputDoesNotAttributeTOTP(t *testing.T) {
	ctx, pool, scope, command, _ := totpEnrollmentOutputDatabase(t)
	if _, err := pool.Raw().Exec(ctx, `CREATE TABLE identity_mfa.otp_factors (
 tenant_id identity.directory_id NOT NULL,user_id identity.directory_id NOT NULL,
 factor_id text COLLATE "C" NOT NULL,state smallint NOT NULL,identifier_id text,label text,
 created_purpose text COLLATE "C" NOT NULL,created_command_id bytea NOT NULL,
 PRIMARY KEY(tenant_id,factor_id),UNIQUE(tenant_id,created_purpose,created_command_id),
 FOREIGN KEY(tenant_id,created_purpose,created_command_id) REFERENCES identity.commands(tenant_id,purpose,command_id));`); err != nil {
		t.Fatal(err)
	}
	// Exercise the reverse optional-history order as well: TOTP must preserve
	// the previously installed OTP preparation exception.
	for _, source := range []migrations.Source{
		UserAnonymizeOTPEnrollmentOutputMigrationSource{Version: 20, ValidationVersion: 21},
		UserAnonymizeTOTPEnrollmentOutputMigrationSource{Version: 22, ValidationVersion: 23},
	} {
		history, err := source.Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, step := range history {
			if _, err := pool.Raw().Exec(ctx, step.UpSQL()); err != nil {
				t.Fatal(err)
			}
		}
	}
	spec, _ := command.Feature()
	key, _ := base64.RawURLEncoding.DecodeString(string(spec.Binding.CommandID))
	tx, err := pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rollbackPreparation(tx) }()
	got, err := StageUserAnonymizeOTPEnrollmentOutputErasure(ctx, tx, scope, spec.Binding.CommandID, UserAnonymizeOTPEnrollmentOutputSelection{
		Contract: testUserAnonymizeContracts()["identity/mfa"], RetentionPolicyVersion: 7,
	})
	if err != nil || got.Status != UserAnonymizeOTPEnrollmentOutputAbsent {
		t.Fatal("shared operation, profile and exact plan attributed TOTP as OTP", got, err)
	}
	var retained bool
	if err := tx.QueryRow(ctx, `SELECT preparation_ciphertext IS NOT NULL FROM identity.commands WHERE command_id=$1`, key).Scan(&retained); err != nil || !retained {
		t.Fatal("OTP absence changed original TOTP custody", err)
	}
	totp, err := StageUserAnonymizeTOTPEnrollmentOutputErasure(ctx, tx, scope, spec.Binding.CommandID, UserAnonymizeTOTPEnrollmentOutputSelection{
		Contract: testUserAnonymizeContracts()["identity/mfa"], RetentionPolicyVersion: 7,
	})
	if err != nil || totp.Status != UserAnonymizeTOTPEnrollmentOutputStaged {
		t.Fatal("OTP history disabled the independently selected TOTP disposition", totp, err)
	}
}
