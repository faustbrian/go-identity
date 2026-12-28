//go:build integration

package postgres

import (
	"context"
	"strings"
	"testing"

	database "github.com/faustbrian/go-postgres"
)

// installPhoneResetComposingBase installs the native custody and the signup,
// password change and password reset output dispositions, as the reset
// completion custody test does.
func installPhoneResetComposingBase(t *testing.T, ctx context.Context, pool *database.Pool) {
	t.Helper()
	privacy := PrivacyExportMigrationSource{Base: StatusMigrationSource{Base: MigrationSource{}, Version: 10}, Version: 11}
	credentials := CredentialMigrationSource{Base: privacy, Version: 12}
	registration := PasswordRegistrationMigrationSource{Base: credentials, Version: 13}
	preparation := PreparationMigrationSource{Base: registration, Version: 14}
	admission := AdmissionPreparationMigrationSource{Base: preparation, Version: 15}
	fence := UserAnonymizeFenceMigrationSource{Base: admission, Version: 16, ValidationVersion: 17}
	installUnlinkPreparationHistory(t, ctx, pool, UserAnonymizeCascadeMigrationSource{Base: fence, Version: 18})

	// These are the native password owner's credential and replacement shapes
	// from password/postgres/migrations.go, including phone-reset's purpose
	// expansion. Importing that adapter would create a package cycle. Stored
	// bytes are opaque fixtures, not usable password or replay material.
	if _, err := pool.Raw().Exec(ctx, `CREATE SCHEMA identity_password;
CREATE TABLE identity_password.credentials (
 tenant_id identity.directory_id NOT NULL,
 user_id identity.directory_id NOT NULL,
 credential_id identity.directory_id NOT NULL,
 version identity.version NOT NULL,
 algorithm text COLLATE "C" NOT NULL CHECK(algorithm IN ('argon2id','bcrypt')),
 encoded_hash text COLLATE "C" NOT NULL CHECK(octet_length(encoded_hash) BETWEEN 1 AND 16384),
 created_at timestamptz NOT NULL DEFAULT transaction_timestamp(),
 updated_at timestamptz NOT NULL DEFAULT transaction_timestamp(),
 PRIMARY KEY(tenant_id,user_id),
 FOREIGN KEY(tenant_id,user_id,credential_id) REFERENCES identity.credential_references(tenant_id,user_id,credential_id),
 CHECK(isfinite(created_at) AND created_at>='0001-01-01 00:00:00+00'::timestamptz AND created_at<'10000-01-01 00:00:00+00'::timestamptz),
 CHECK(isfinite(updated_at) AND updated_at>=created_at AND updated_at<'10000-01-01 00:00:00+00'::timestamptz)
);
CREATE TABLE identity_password.replacements (
 tenant_id identity.directory_id NOT NULL,
 command_id bytea NOT NULL CHECK(octet_length(command_id)=16),
 purpose text COLLATE "C" NOT NULL CHECK(purpose IN ('identity.password.change','identity.password.reset-complete','identity.phone.password-reset-complete')),
 user_id identity.directory_id NOT NULL,
 credential_id identity.directory_id NOT NULL,
 before_version identity.version NOT NULL,
 after_version identity.version NOT NULL,
 binding_digest bytea NOT NULL CHECK(octet_length(binding_digest)=32),
 PRIMARY KEY(tenant_id,command_id),
 FOREIGN KEY(tenant_id,purpose,command_id) REFERENCES identity.commands(tenant_id,purpose,command_id),
 CHECK(after_version=before_version+1)
);`); err != nil {
		t.Fatal("install native password custody", err)
	}
	signupHistory, err := (UserAnonymizeSignupOutputMigrationSource{Version: 19, ValidationVersion: 20}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	changeHistory, err := (UserAnonymizePasswordChangeOutputMigrationSource{Version: 21, ValidationVersion: 22}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range append(signupHistory, changeHistory...) {
		tx, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec(ctx, step.UpSQL()); err != nil {
			_ = tx.Rollback(ctx)
			t.Fatal("install original named output history", err)
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
	}
	resetHistory, err := (UserAnonymizePasswordResetCompletionOutputMigrationSource{Version: 23, ValidationVersion: 24}).Load(ctx)
	if err != nil || len(resetHistory) != 2 {
		t.Fatal("load reset completion output extension", err)
	}
	for _, step := range resetHistory {
		tx, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec(ctx, step.UpSQL()); err != nil {
			_ = tx.Rollback(ctx)
			t.Fatal("extend installed signup and change output history", err)
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
	}
}

// From each of the four guard bodies known to precede it, the composing
// phone step writes the phone-widened body with the profile predicate it
// found: profile 2 from the reset or phone body, IN (2,4) from either
// declared body. Its validation step then validates the same shape, and
// declaration retention is ready exactly when the input was declared.
func TestPhoneResetComposingStepPreservesEachKnownBody(t *testing.T) {
	for _, tc := range []struct {
		name                string
		phoneFirst, declare bool
	}{
		{"reset", false, false}, {"reset declared", false, true}, {"phone", true, false}, {"phone declared", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, pool := lifecyclePositionDatabase(t)
			installPhoneResetComposingBase(t, ctx, pool)
			exec := func(sql, what string) {
				t.Helper()
				if _, err := pool.Raw().Exec(ctx, sql); err != nil {
					t.Fatal(what, err)
				}
			}
			phone, err := (UserAnonymizePhoneResetCompletionOutputMigrationSource{Version: 25, ValidationVersion: 26}).Load(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if tc.phoneFirst {
				exec(phone[0].UpSQL(), "install the phone step first")
			}
			if tc.declare {
				counter, err := (CounterPreparationMigrationSource{Base: MigrationSource{}, Version: 30}).Load(ctx)
				if err != nil {
					t.Fatal(err)
				}
				declaration, err := (UserAnonymizeResetCompletionDeclarationMigrationSource{Version: 31, ValidationVersion: 32}).Load(ctx)
				if err != nil {
					t.Fatal(err)
				}
				for _, step := range append(counter[len(counter)-1:], declaration...) {
					exec(step.UpSQL(), "install the declaration "+step.Name())
				}
			}
			exec(phone[0].UpSQL(), "run the composing phone step")
			exec(phone[1].UpSQL(), "validate the shape after the composing phone step")
			var body, shape string
			var validated bool
			if err := pool.Raw().QueryRow(ctx, `SELECT p.prosrc,pg_catalog.pg_get_constraintdef(k.oid),k.convalidated
 FROM pg_catalog.pg_proc p, pg_catalog.pg_constraint k
 WHERE p.oid='identity.guard_password_reset_output_disposition()'::pg_catalog.regprocedure
 AND k.conrelid='identity.commands'::pg_catalog.regclass AND k.conname='identity_password_reset_output_disposition_shape'`).Scan(&body, &shape, &validated); err != nil {
				t.Fatal(err)
			}
			_, rest, _ := strings.Cut(resetCompletionOutputGuardBeforePurposeSQL+`OLD.purpose`+storedResetOutputPurposesSQL+resetCompletionOutputGuardAfterPurposeSQL, "AS $$")
			want, _, _ := strings.Cut(rest, "$$;")
			if tc.declare {
				want = strings.Replace(want, resetDeclarationOldGuard, resetDeclarationNewGuard, 1)
			}
			if body != want || !validated || strings.Contains(shape, "(preparation_profile = 2)") == tc.declare ||
				!strings.Contains(shape, phoneResetCompletionOutputPurpose) {
				t.Fatal("the composing phone step wrote the wrong guard or shape", tc.name, validated, shape)
			}
			ready := RequireResetCompletionDeclarationRetention(ctx, pool) == nil
			if ready != tc.declare {
				t.Fatal("declaration retention readiness changed across the phone step", tc.name, ready)
			}
		})
	}
}
