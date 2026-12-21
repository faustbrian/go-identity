//go:build integration

package postgres

import (
	"context"
	"encoding/base64"
	"errors"
	"strconv"
	"testing"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	migrationdb "github.com/faustbrian/go-migrations/v3/postgres"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/stdlib"
)

// Real published history, constrained receipt SQL and retained readback. The
// original native password journey separately proves the complete coordinator,
// code/capability/MFA/material/session/recovery composition after publication.
// Synthetic journal/reference setup grants no reset or positive receipt authority.
func TestEmailOTPResetReceiptMigrationPostgres(t *testing.T) {
	ctx, pool, _ := newAccountAuthorityStore(t)
	sqlDB := stdlib.OpenDB(*pool.Raw().Config().ConnConfig)
	t.Cleanup(func() { _ = sqlDB.Close() })
	backend, err := migrationdb.New(sqlDB)
	if err != nil {
		t.Fatal(err)
	}
	legacy := emailOTPReceiptLegacyHistory()
	runner, err := migrations.NewRunner(legacy, backend)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := runner.Up(ctx); err != nil {
		t.Fatal("existing replacement/reset/phone/admin history", err)
	}
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.credential_references(tenant_id,user_id,credential_id,kind,owner,version,enabled) VALUES('tenant-a','owner','password-a',1,'identity/password',7,true)`); err != nil {
		t.Fatal(err)
	}
	receipt := CredentialReplacementReceipt{Credential: identity.CredentialRef{ID: "password-a", TenantID: "tenant-a", UserID: "owner", Kind: identity.CredentialPassword, Owner: "identity/password", Version: 8}, BeforeUserVersion: 1, AfterUserVersion: 2, BeforeAuthorityVersion: 1, AfterAuthorityVersion: 2, BeforeCredentialVersion: 7}
	seedCommand := func(operation string) identity.CommandID {
		t.Helper()
		id, err := identity.NewCommandID()
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := base64.RawURLEncoding.DecodeString(string(id))
		if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields) VALUES($1,'tenant-a',$2,decode(repeat('01',32),'hex'),1,decode('01','hex'))`, raw, operation); err != nil {
			t.Fatal("synthetic original receipt scope", err)
		}
		if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.commands(command_id,tenant_id,purpose) VALUES($1,'tenant-a',$2)`, raw, operation); err != nil {
			t.Fatal("synthetic original receipt journal", err)
		}
		return id
	}
	insert := func(id identity.CommandID, operation string, value CredentialReplacementReceipt, commit bool) error {
		t.Helper()
		tx, err := pool.Raw().Begin(ctx)
		if err != nil {
			return err
		}
		defer tx.Rollback(ctx)
		if err := insertEmailOTPReceipt(ctx, tx, id, operation, value); err != nil {
			return err
		}
		if commit {
			return tx.Commit(ctx)
		}
		return nil
	}
	retained := map[identity.CommandID]string{}
	for _, operation := range []string{"identity.password.change", "identity.password.reset-complete", "identity.phone.password-reset-complete", "identity.admin.user-password-set"} {
		id := seedCommand(operation)
		if err := insert(id, operation, receipt, true); err != nil {
			t.Fatal("predecessor receipt no longer accepted", err)
		}
		retained[id] = operation
	}
	const selected = "identity.otp.password-reset"
	original := seedCommand(selected)
	err = insert(original, selected, receipt, true)
	var check *pgconn.PgError
	if !errors.As(err, &check) || check.Code != "23514" || check.ConstraintName != "credential_replacements_operation_check" {
		t.Fatal("pre-suffix history did not expose the selected native receipt failure")
	}
	runner, err = migrations.NewRunner(EmailOTPPasswordResetMigrationSource{Base: legacy, Version: 17}, backend)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := runner.Up(ctx); err != nil {
		t.Fatal("selected receipt expand then validate", err)
	}
	if err := insert(original, selected, receipt, true); err != nil {
		t.Fatal("exact original selected receipt remains rejected", err)
	}
	retained[original] = selected
	// Historical receipt reads must not replace original successors with newer
	// mutable account/reference versions or fabricate a committed command result.
	if _, err := pool.Raw().Exec(ctx, `UPDATE identity.users SET version=9,credential_version=9 WHERE tenant_id='tenant-a' AND user_id='owner';
UPDATE identity.credential_references SET version=9 WHERE tenant_id='tenant-a' AND user_id='owner' AND credential_id='password-a'`); err != nil {
		t.Fatal(err)
	}
	for id, operation := range retained {
		var gotOperation, userBefore, userAfter, authorityBefore, authorityAfter, credentialBefore, credentialAfter string
		if err := pool.Raw().QueryRow(ctx, `SELECT operation,before_user_version::text,after_user_version::text,before_authority_version::text,after_authority_version::text,before_credential_version::text,after_credential_version::text FROM identity.credential_replacements WHERE command_id=$1 AND tenant_id='tenant-a' AND user_id='owner' AND credential_id='password-a'`, string(id)).Scan(&gotOperation, &userBefore, &userAfter, &authorityBefore, &authorityAfter, &credentialBefore, &credentialAfter); err != nil || gotOperation != operation || userBefore != "1" || userAfter != "2" || authorityBefore != "1" || authorityAfter != "2" || credentialBefore != "7" || credentialAfter != "8" {
			t.Fatal("retained original receipt changed during schema/recovery readback", err)
		}
	}
	rolledBack := seedCommand(selected)
	if err := insert(rolledBack, selected, receipt, false); err != nil {
		t.Fatal(err)
	}
	var exists bool
	if err := pool.Raw().QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM identity.credential_replacements WHERE command_id=$1)`, string(rolledBack)).Scan(&exists); err != nil || exists {
		t.Fatal("rolled-back selected receipt became retained recovery evidence", err)
	}
	for _, mode := range []string{"foreign action", "skipped successor", "foreign credential"} {
		operation, value := selected, receipt
		code := "23514"
		switch mode {
		case "foreign action":
			operation = "identity.otp.check"
		case "skipped successor":
			value.Credential.Version++
		case "foreign credential":
			value.Credential.ID = "foreign"
			code = "23503"
		}
		id := seedCommand(operation)
		err := insert(id, operation, value, true)
		if !errors.As(err, &check) || check.Code != code {
			t.Fatal("receipt suffix weakened operation, successor or reference integrity", mode)
		}
	}
}

func insertEmailOTPReceipt(ctx context.Context, tx pgx.Tx, id identity.CommandID, operation string, value CredentialReplacementReceipt) error {
	raw, err := base64.RawURLEncoding.DecodeString(string(id))
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `INSERT INTO identity.credential_replacements(command_id,command_key,tenant_id,user_id,credential_id,operation,before_user_version,after_user_version,before_authority_version,after_authority_version,before_credential_version,after_credential_version) VALUES($1,$2,$3,$4,$5,$6,$7::numeric,$8::numeric,$9::numeric,$10::numeric,$11::numeric,$12::numeric)`, string(id), raw, string(value.Credential.TenantID), string(value.Credential.UserID), string(value.Credential.ID), operation, strconv.FormatUint(value.BeforeUserVersion, 10), strconv.FormatUint(value.AfterUserVersion, 10), strconv.FormatUint(value.BeforeAuthorityVersion, 10), strconv.FormatUint(value.AfterAuthorityVersion, 10), strconv.FormatUint(value.BeforeCredentialVersion, 10), strconv.FormatUint(value.Credential.Version, 10))
	return err
}
