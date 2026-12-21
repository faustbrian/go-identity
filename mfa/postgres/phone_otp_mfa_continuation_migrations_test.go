package mfapostgres

import (
	"context"
	"errors"
	"testing"

	migrations "github.com/faustbrian/go-migrations/v3"
)

func phoneOTPContinuationBase() migrations.Source {
	return PasswordContinuationMigrationSource{Base: ContinuationMigrationSource{Base: MigrationSource{Version: 1}, Version: 2}, Version: 3}
}

func TestPhoneOTPContinuationMigrationPreservesNativeOrigins(t *testing.T) {
	var full migrations.Source = phoneOTPContinuationBase()
	full = VerificationContinuationMigrationSource{Base: full, Version: 4}
	full = UsernameContinuationMigrationSource{Base: full, Version: 5, VerificationSignin: true}
	full = PhoneContinuationMigrationSource{Base: full, Version: 6, VerificationSignin: true, UsernameSignin: true}
	full = PasskeyContinuationMigrationSource{Base: full, Version: 7, PasswordSignin: true, VerificationSignin: true, UsernameSignin: true, PhoneSignin: true}
	for _, profile := range []struct {
		name, previous, purposes string
		base                     migrations.Source
	}{
		{"password", "continuations_origin_purpose_check", "'identity.magic-link.consume','identity.password.signin'", phoneOTPContinuationBase()},
		{"full", "continuations_origin_purpose_passkey_v1", "'identity.magic-link.consume','identity.password.signin','identity.email.verification-signin','identity.username.signin','identity.phone.password-signin','identity.passkey.signin-verify'", full},
	} {
		t.Run(profile.name, func(t *testing.T) {
			before, err := profile.base.Load(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			after, err := (PhoneOTPContinuationMigrationSource{Base: profile.base, Version: 8, ValidationVersion: 9}).Load(t.Context())
			if err != nil || len(after) != len(before)+2 {
				t.Fatal("missing separate phone-OTP origin expansion and validation", err)
			}
			for i, old := range before {
				if old != after[i] {
					t.Fatal("native predecessor migration changed", i)
				}
			}
			for i, stage := range after[len(before):] {
				if stage.Version() != migrations.Version(8+i) || stage.TransactionMode() != migrations.TransactionModeDefault || stage.DownSQL() != "" {
					t.Fatal("origin expansion must remain forward-only and transactional")
				}
			}
			want := "SET LOCAL lock_timeout = '5s';\nALTER TABLE identity_mfa.continuations DROP CONSTRAINT " + profile.previous + ", ADD CONSTRAINT continuations_origin_purpose_phone_otp_v1 CHECK(origin_purpose IN(" + profile.purposes + ",'identity.phone.signin')) NOT VALID;\n"
			if after[len(before)].UpSQL() != want || after[len(before)+1].UpSQL() != "SET LOCAL lock_timeout = '5s';\nALTER TABLE identity_mfa.continuations VALIDATE CONSTRAINT continuations_origin_purpose_phone_otp_v1;\n" {
				t.Fatal("phone-OTP origin changed an existing purpose or combined validation")
			}
		})
	}
}

func TestPhoneOTPContinuationMigrationRejectsUnknownOriginHistory(t *testing.T) {
	history, err := phoneOTPContinuationBase().Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	modified := append([]migrations.Migration(nil), history...)
	modified[2], err = migrations.NewMigration(3, history[2].Name(), migrations.TransactionModeDefault, history[2].UpSQL()+"SELECT 1;", "")
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []PhoneOTPContinuationMigrationSource{
		{}, {Base: (*MigrationSource)(nil), Version: 8, ValidationVersion: 9},
		{Base: phoneOTPContinuationBase(), Version: 3, ValidationVersion: 9},
		{Base: phoneOTPContinuationBase(), Version: 8, ValidationVersion: 8},
		{Base: MigrationSource{Version: 1}, Version: 8, ValidationVersion: 9},
		{Base: trustedDeviceRevokeStorageHistory(modified), Version: 8, ValidationVersion: 9},
		{Base: trustedDeviceRevokeStorageHistory{history[1], history[0]}, Version: 8, ValidationVersion: 9},
	} {
		if result, err := bad.Load(t.Context()); err == nil || result != nil {
			t.Fatal("unknown native continuation predecessor accepted")
		}
	}
	source := PhoneOTPContinuationMigrationSource{Base: phoneOTPContinuationBase(), Version: 8, ValidationVersion: 9}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if result, err := source.Load(ctx); !errors.Is(err, context.Canceled) || result != nil {
		t.Fatal("cancellation lost", err)
	}
	installed, err := source.Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if result, err := (PhoneOTPContinuationMigrationSource{Base: trustedDeviceRevokeStorageHistory(installed), Version: 10, ValidationVersion: 11}).Load(t.Context()); err == nil || result != nil {
		t.Fatal("duplicate phone-OTP origin suffix accepted")
	}
}
