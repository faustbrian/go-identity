//go:build integration

package mfapostgres

import (
	"context"
	"testing"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

func TestUserAnonymizeOTPVerificationRejectsUnauthenticatedOriginal(t *testing.T) {
	f := newSSOOIDCJITFactorMigrationFixture(t, userAnonymizeOTPVerificationHistory())
	user, signup := f.prepare(t, "identity.password.signup")
	id := insertUserAnonymizeOTPVerification(t, f, user, signup, "identity.mfa.factor-update")
	for _, mode := range []string{"corrupt record", "oversized record", "changed native enrollment", "uncommitted original", "aborted original"} {
		t.Run(mode, func(t *testing.T) {
			tx, err := f.pool.Raw().Begin(f.ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback(context.Background())
			query := `UPDATE identity_mfa.otp_factor_verifications SET record=decode('01','hex') WHERE proof_id=$1`
			switch mode {
			case "oversized record":
				if _, err := tx.Exec(f.ctx, `ALTER TABLE identity_mfa.otp_factor_verifications DROP CONSTRAINT otp_factor_verifications_record_check`); err != nil {
					t.Fatal(err)
				}
				query = `UPDATE identity_mfa.otp_factor_verifications SET record=decode(repeat('01',32769),'hex') WHERE proof_id=$1`
			case "changed native enrollment":
				query = `UPDATE identity_mfa.otp_factor_verifications SET enrollment_version=3 WHERE proof_id=$1`
			case "uncommitted original":
				query = `UPDATE identity.commands SET state='pending',result_version=NULL,terminal_class=NULL,result=NULL,terminal_at=NULL WHERE command_id=(SELECT command_id FROM identity_mfa.otp_factor_verifications WHERE proof_id=$1)`
			case "aborted original":
				query = `UPDATE identity.commands SET state='aborted',terminal_class='denied' WHERE command_id=(SELECT command_id FROM identity_mfa.otp_factor_verifications WHERE proof_id=$1)`
			}
			if _, err := tx.Exec(f.ctx, query, id); err != nil {
				t.Fatal("prepare contradictory original", err)
			}
			const snapshot = `SELECT to_jsonb(v)::text FROM identity_mfa.otp_factor_verifications v WHERE proof_id=$1`
			var before, after string
			if err := tx.QueryRow(f.ctx, snapshot, id).Scan(&before); err != nil {
				t.Fatal(err)
			}
			page, err := eraseUserAnonymizeOTPVerificationPage(f.ctx, tx, kernel.UserAnonymizeCascadeScope{TenantID: "tenant-a", UserID: identity.UserID(user)}, UserAnonymizeOTPVerificationPage{Limit: 64}, userAnonymizeOTPVerificationKeys())
			if err == nil || page != (UserAnonymizeOTPVerificationPageResult{}) {
				t.Fatal("unauthenticated original authorized material erasure", err)
			}
			if err := tx.QueryRow(f.ctx, snapshot, id).Scan(&after); err != nil || after != before {
				t.Fatal("rejected original changed signed material/history", err)
			}
		})
	}
}

func TestUserAnonymizeOTPVerificationRetainsOptionalDisableHistory(t *testing.T) {
	base := OTPDisableMigrationSource{Base: OTPFactorRemovalMigrationSource{Base: userAnonymizeOTPFactorHistory(), Version: 18}, Version: 19}
	f := newSSOOIDCJITFactorMigrationFixture(t, UserAnonymizeOTPVerificationErasureMigrationSource{Base: base, Version: 20})
	user, signup := f.prepare(t, "identity.password.signup")
	id := insertUserAnonymizeOTPVerification(t, f, user, signup, "identity.mfa.disable")
	used := insertUserAnonymizeTOTPVerificationJournal(t, f, "identity.mfa.disable")
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE identity_mfa.otp_factor_verifications SET used_command_id=$2,used_purpose='identity.mfa.disable',used_at='2026-01-01T00:02:00Z' WHERE proof_id=$1`, id, used); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO identity_mfa.otp_factor_update_effects(tenant_id,user_id,command_id,purpose,factor_id,before_version,after_version,before_authority,after_authority,proof_id,action,recovery_identity,disable_target)
 VALUES('tenant-a',$3,$2,'identity.mfa.disable',$1,1,2,7,8,$1,2,decode(repeat('01',32),'hex'),1)`, id, used, user); err != nil {
		t.Fatal(err)
	}
	tx, err := f.pool.Raw().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(context.Background())
	const history = `SELECT jsonb_build_object('proof',(SELECT to_jsonb(v)-'record' FROM identity_mfa.otp_factor_verifications v WHERE proof_id=$1),'effect',(SELECT to_jsonb(e) FROM identity_mfa.otp_factor_update_effects e WHERE proof_id=$1))::text`
	var before, after string
	if err := tx.QueryRow(f.ctx, history, id).Scan(&before); err != nil {
		t.Fatal(err)
	}
	page, err := eraseUserAnonymizeOTPVerificationPage(f.ctx, tx, kernel.UserAnonymizeCascadeScope{TenantID: "tenant-a", UserID: identity.UserID(user)}, UserAnonymizeOTPVerificationPage{Limit: 64}, userAnonymizeOTPVerificationKeys())
	if err != nil || page.Examined != 1 || page.Erased != 1 {
		t.Fatal("legacy optional Disable original could not be disposed", err)
	}
	if err := tx.QueryRow(f.ctx, history, id).Scan(&after); err != nil || after != before {
		t.Fatal("disposal rewrote optional Disable use/effect lineage", err)
	}
}
