//go:build integration

package mfapostgres

import (
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
)

// Storage-only rows for the confirmation route's dispatch: the factor a
// binding names decides the owner by its immutable kind, read in the
// recovery's transaction, and a binding naming no factor is refused by name,
// never defaulted to enrollment.
func TestOTPConfirmationDispatchPostgres(t *testing.T) {
	removal := otpReplacementNativeRemovalHistory()
	f := newSSOOIDCJITFactorMigrationFixture(t, removal)
	steps, err := otpReplacementMigrationFixtureSource(removal, 21).Load(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range steps[len(steps)-5:] {
		applyOTPReplacementMigration(t, f, step)
	}
	guarded, err := (OTPReplacementBindingGuardMigrationSource{Base: otpReplacementRetainedHistory(steps), Version: 42}).Load(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	applyOTPReplacementMigration(t, f, guarded[len(guarded)-1])
	// Seed in its own committed statement, so the dispatch transaction below
	// holds only the locks the dispatch itself takes.
	if _, err = f.pool.Raw().Exec(f.ctx, `SET statement_timeout='5s';SET lock_timeout='250ms';
INSERT INTO identity.users(tenant_id,user_id,status,version) VALUES('tenant-a','dispatch-user','active',1);
INSERT INTO identity.identifiers(tenant_id,user_id,identifier_id,kind,canonical_value,verified,is_primary,version,verification_state,verification_version,verified_at)
VALUES('tenant-a','dispatch-user','dispatch-email','email','dispatch@example.invalid',true,true,1,2,1,clock_timestamp()-interval '2 minutes');
INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
SELECT decode(md5(c),'hex'),'tenant-a',p,decode(repeat('01',32),'hex'),1,decode('01','hex') FROM (VALUES('signup','identity.password.signup'),('enable-active','identity.mfa.enable'),('verify-active','identity.mfa.otp-verify'),('enable-pending','identity.mfa.enable'),('update-replacement','identity.mfa.factor-update')) v(c,p);
INSERT INTO identity.commands(command_id,tenant_id,purpose)
SELECT decode(md5(c),'hex'),'tenant-a',p FROM (VALUES('signup','identity.password.signup'),('enable-active','identity.mfa.enable'),('verify-active','identity.mfa.otp-verify'),('enable-pending','identity.mfa.enable'),('update-replacement','identity.mfa.factor-update')) v(c,p);
INSERT INTO identity_mfa.factor_authorities(tenant_id,user_id,version,active_factors,initialized_command_id,initialized_purpose)
VALUES('tenant-a','dispatch-user',1,1,decode(md5('signup'),'hex'),'identity.password.signup');
INSERT INTO identity_mfa.otp_factors(tenant_id,user_id,factor_id,state,enrollment_version,row_version,channel,identifier_id,identifier_version,verification_version,created_command_id,created_purpose,created_at,enrollment_expires_at,confirmed_at,activation_command_id,activation_before_version,activation_authority_before)
VALUES('tenant-a','dispatch-user','AAAAAAAAAAAAAAAAAAAAAQ',2,1,2,'email','dispatch-email',1,1,decode(md5('enable-active'),'hex'),'identity.mfa.enable',clock_timestamp()-interval '1 minute',clock_timestamp()+interval '4 minutes',clock_timestamp()-interval '30 seconds',decode(md5('verify-active'),'hex'),1,1);
INSERT INTO identity_mfa.otp_factors(tenant_id,user_id,factor_id,state,enrollment_version,row_version,channel,identifier_id,identifier_version,verification_version,created_command_id,created_purpose,created_at,enrollment_expires_at)
VALUES('tenant-a','dispatch-user','AAAAAAAAAAAAAAAAAAAAAg',1,1,1,'email','dispatch-email',1,1,decode(md5('enable-pending'),'hex'),'identity.mfa.enable',clock_timestamp()-interval '1 minute',clock_timestamp()+interval '4 minutes');
INSERT INTO identity_mfa.otp_factors(tenant_id,user_id,factor_id,state,enrollment_version,row_version,channel,identifier_id,identifier_version,verification_version,created_command_id,created_purpose,created_at,enrollment_expires_at,replaces_factor_id,replaces_version)
VALUES('tenant-a','dispatch-user','AAAAAAAAAAAAAAAAAAAAAw',1,1,1,'email','dispatch-email',1,1,decode(md5('update-replacement'),'hex'),'identity.mfa.factor-update',clock_timestamp()-interval '1 minute',clock_timestamp()+interval '4 minutes','AAAAAAAAAAAAAAAAAAAAAQ',2);`); err != nil {
		t.Fatal("seed one active, one pending enrollment and one pending replacement factor", err)
	}
	tx, err := f.pool.Raw().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(f.ctx)
	const original = identity.CommandID("BQUFBQUFBQUFBQUFBQUFBQ")
	binding := func(record string) identity.CommandBinding {
		return identity.CommandBinding{TenantID: "tenant-a", UserID: "dispatch-user", RecordID: record}
	}
	for name, want := range map[string]bool{"AAAAAAAAAAAAAAAAAAAAAg": false, "AAAAAAAAAAAAAAAAAAAAAw": true} {
		replaces, err := pendingOTPConfirmationReplaces(f.ctx, tx, binding(name), original)
		if err != nil || replaces != want {
			t.Fatal("a pending factor was routed to the wrong confirmation owner", name, replaces, err)
		}
	}
	// The read takes no row lock: the kind it routes by is immutable, and a
	// lock here would precede the confirmation's own factor lock.
	var locked bool
	if err := tx.QueryRow(f.ctx, `SELECT EXISTS(SELECT 1 FROM pg_locks l JOIN pg_class c ON c.oid=l.relation WHERE c.relname='otp_factors' AND l.pid=pg_backend_pid() AND l.mode IN('RowShareLock','RowExclusiveLock'))`).Scan(&locked); err != nil || locked {
		t.Fatal("the dispatch locked factor rows ahead of the confirmation's lock order", err)
	}
	if _, err := tx.Exec(f.ctx, `SAVEPOINT immutable_kind`); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]string{
		"binding": `UPDATE identity_mfa.otp_factors SET replaces_factor_id=NULL,replaces_version=NULL WHERE factor_id='AAAAAAAAAAAAAAAAAAAAAw'`,
		"purpose": `UPDATE identity_mfa.otp_factors SET created_purpose='identity.mfa.enable' WHERE factor_id='AAAAAAAAAAAAAAAAAAAAAw'`,
	} {
		if _, err := tx.Exec(f.ctx, change); err == nil {
			t.Fatal("the database let a replacement factor's kind change after insert; the dispatch would race", name)
		}
		if _, err := tx.Exec(f.ctx, `ROLLBACK TO SAVEPOINT immutable_kind`); err != nil {
			t.Fatal(err)
		}
	}
	// Without the replacement owner composed, only an enrollment's own factor
	// reaches the enrollment owner; a leftover replacement confirmation is
	// refused by name, never settled as an enrollment.
	if err := otpConfirmationEnrolls(f.ctx, tx, binding("AAAAAAAAAAAAAAAAAAAAAg"), original); err != nil {
		t.Fatal("an enrollment's pending factor did not reach the enrollment owner", err)
	}
	for name, record := range map[string]string{
		"replacement factor": "AAAAAAAAAAAAAAAAAAAAAw",
		"missing factor":     "AAAAAAAAAAAAAAAAAAAABA",
		"malformed record":   "not-a-command-id",
	} {
		var refused OTPConfirmationDispatchError
		if err := otpConfirmationEnrolls(f.ctx, tx, binding(record), original); !errors.As(err, &refused) || refused.CommandID != original {
			t.Fatal("without the replacement owner, a confirmation that is no enrollment was not refused by name", name, err)
		}
	}
	// Any existing row routes by its immutable kind, whatever its state: an
	// active factor replaces none, and a pending replacement the expiry sweep
	// retired still routes to the replacement owner, whose recovery settles
	// the abandoned confirmation.
	if replaces, err := pendingOTPConfirmationReplaces(f.ctx, tx, binding("AAAAAAAAAAAAAAAAAAAAAQ"), original); err != nil || replaces {
		t.Fatal("an active factor was not routed to the enrollment owner", replaces, err)
	}
	if _, err := tx.Exec(f.ctx, `UPDATE identity_mfa.otp_factors SET state=3,identifier_id=NULL,identifier_version=NULL,verification_version=NULL,row_version=row_version+1
 WHERE tenant_id='tenant-a' AND user_id='dispatch-user' AND replaces_factor_id='AAAAAAAAAAAAAAAAAAAAAQ' AND state=1`); err != nil {
		t.Fatal("expire the pending replacement as the sweep does", err)
	}
	if replaces, err := pendingOTPConfirmationReplaces(f.ctx, tx, binding("AAAAAAAAAAAAAAAAAAAAAw"), original); err != nil || !replaces {
		t.Fatal("a swept replacement was not routed to the replacement owner", replaces, err)
	}
	for name, record := range map[string]string{
		"missing factor":   "AAAAAAAAAAAAAAAAAAAABA",
		"malformed record": "not-a-command-id",
		"user record":      "dispatch-user",
	} {
		var refused OTPConfirmationDispatchError
		if replaces, err := pendingOTPConfirmationReplaces(f.ctx, tx, binding(record), original); !errors.As(err, &refused) || refused.CommandID != original || !errors.As(err, new(identity.ForbiddenError)) || replaces {
			t.Fatal("an inconsistent confirmation was not refused by name", name, replaces, err)
		}
	}
}
