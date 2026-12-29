//go:build integration

package mfapostgres

import (
	"slices"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
)

// An OAuth signin offers only methods the user has a confirmed factor for:
// a confirmed TOTP factor yields ["totp"], while an unconfirmed one, or a user
// with no factor at all, yields nothing, so no continuation is handed out.
func TestOAuthSigninCompletableMethodsPostgres(t *testing.T) {
	f, user := newUserAnonymizeRecoveryFixture(t)
	installUserAnonymizeRecoverySchema(t, f)
	read := func(u string, offered ...string) ([]string, error) {
		t.Helper()
		return ReadOAuthSigninCompletableMethods(f.ctx, f.pool, "tenant-a", identity.UserID(u), offered, time.Second)
	}
	if got, err := read(user, "totp"); err != nil || !slices.Equal(got, []string{"totp"}) {
		t.Fatal("a confirmed TOTP factor was not completable", got, err)
	}
	// The active set of the confirmed TOTP factor still has an unconsumed
	// code, so a recovery code is completable beside TOTP, never alone, and
	// not once that set is retired.
	if got, err := read(user, "totp", "recovery-code"); err != nil || !slices.Equal(got, []string{"totp", "recovery-code"}) {
		t.Fatal("a usable recovery set beside TOTP was not completable", got, err)
	}
	if got, err := read(user, "recovery-code"); err != nil || len(got) != 0 {
		t.Fatal("a recovery code alone was completable", got, err)
	}
	var active string
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT set_id FROM identity_mfa.recovery_sets WHERE tenant_id='tenant-a' AND user_id=$1 AND state=2`, user).Scan(&active); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE identity_mfa.recovery_sets SET state=3,row_version=row_version+1 WHERE tenant_id='tenant-a' AND set_id=$1`, active); err != nil {
		t.Fatal(err)
	}
	if got, err := read(user, "totp", "recovery-code"); err != nil || !slices.Equal(got, []string{"totp"}) {
		t.Fatal("a retired recovery set was completable", got, err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE identity_mfa.recovery_sets SET state=2,row_version=row_version+1 WHERE tenant_id='tenant-a' AND set_id=$1`, active); err != nil {
		t.Fatal("restore the active set", err)
	}
	if got, err := read(user, "totp", "recovery-code"); err != nil || !slices.Equal(got, []string{"totp", "recovery-code"}) {
		t.Fatal("restoring the active set did not restore completability", got, err)
	}
	// Every code of the active set consumed: nothing is left to complete with.
	_, consumed := f.prepare(t, "identity.mfa.recovery-use")
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE identity_mfa.recovery_codes k SET consumed_command_id=$2,consumed_purpose='identity.mfa.recovery-use',consumed_at=clock_timestamp()
FROM identity_mfa.recovery_sets r WHERE r.tenant_id=k.tenant_id AND r.set_id=k.set_id AND r.user_id=$1 AND r.state=2 AND k.consumed_command_id IS NULL`, user, consumed); err != nil {
		t.Fatal("consume every code of the active set", err)
	}
	if got, err := read(user, "totp", "recovery-code"); err != nil || !slices.Equal(got, []string{"totp"}) {
		t.Fatal("an exhausted recovery set was completable", got, err)
	}
	other, _ := f.prepare(t, "identity.password.signup")
	if got, err := read(other, "totp"); err != nil || len(got) != 0 {
		t.Fatal("a user without a factor was offered a method", got, err)
	}
	for _, offered := range [][]string{{"security-key"}, {"totp", "totp"}, {"otp", "otp"}, {"recovery-code", "recovery-code"}, nil} {
		if got, err := read(user, offered...); err == nil || got != nil {
			t.Fatal("a method without an OAuth completion was read", offered, got)
		}
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE identity_mfa.totp_factors SET state=1,confirmed_at=NULL,last_step=NULL WHERE tenant_id='tenant-a' AND user_id=$1`, user); err != nil {
		t.Fatal(err)
	}
	if got, err := read(user, "totp"); err != nil || len(got) != 0 {
		t.Fatal("an unconfirmed TOTP factor was completable", got, err)
	}
	// OTP is read only when offered, from the native OTP factor storage: a
	// confirmed OTP factor is completable, a pending one is not, and the
	// offered order is kept.
	for _, migration := range []struct{ name, sql string }{{"factor references", factorReferenceSQL}, {"OTP factors", otpFactorSQL}} {
		if _, err := f.pool.Raw().Exec(f.ctx, migration.sql); err != nil {
			t.Fatal("apply actual native schema suffix: "+migration.name, err)
		}
	}
	otpUser, signup := f.prepare(t, "identity.password.signup")
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO identity_mfa.factor_authorities(tenant_id,user_id,version,active_factors,initialized_command_id,initialized_purpose) VALUES('tenant-a',$1,1,1,$2,'identity.password.signup')`, otpUser, signup); err != nil {
		t.Fatal(err)
	}
	_, created := f.prepare(t, "identity.mfa.enable")
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO identity.identifiers(tenant_id,user_id,identifier_id,kind,canonical_value,verified,is_primary,version,verification_state,verification_version,verified_at) VALUES('tenant-a',$1,'oauth-otp-email','email','oauth-otp@example.invalid',true,true,1,2,1,clock_timestamp())`, otpUser); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO identity_mfa.otp_factors(tenant_id,user_id,factor_id,state,enrollment_version,row_version,channel,identifier_id,identifier_version,verification_version,created_command_id,created_purpose,created_at,enrollment_expires_at) VALUES('tenant-a',$1,'oauth-otp-factor-0000A',1,1,1,'email','oauth-otp-email',1,1,$2,'identity.mfa.enable',clock_timestamp(),clock_timestamp()+interval '5 minutes')`, otpUser, created); err != nil {
		t.Fatal("seed pending native OTP factor", err)
	}
	if got, err := read(otpUser, "totp", "otp"); err != nil || len(got) != 0 {
		t.Fatal("a pending OTP factor was completable", got, err)
	}
	_, activation := f.prepare(t, "identity.mfa.otp-verify")
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE identity_mfa.otp_factors SET state=2,confirmed_at=clock_timestamp(),activation_command_id=$2,activation_before_version=1,activation_authority_before=1 WHERE tenant_id='tenant-a' AND user_id=$1`, otpUser, activation); err != nil {
		t.Fatal("confirm native OTP factor", err)
	}
	if got, err := read(otpUser, "totp", "otp"); err != nil || !slices.Equal(got, []string{"otp"}) {
		t.Fatal("a confirmed OTP factor was not completable", got, err)
	}
	// The challenge commit fence refuses a factor whose identifier moved past
	// the versions it was confirmed against, so it is not completable either.
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE identity.identifiers SET version=version+1 WHERE tenant_id='tenant-a' AND user_id=$1 AND identifier_id='oauth-otp-email'`, otpUser); err != nil {
		t.Fatal(err)
	}
	if got, err := read(otpUser, "otp"); err != nil || len(got) != 0 {
		t.Fatal("an OTP factor with a moved identifier version was completable", got, err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE identity.identifiers SET version=version-1 WHERE tenant_id='tenant-a' AND user_id=$1 AND identifier_id='oauth-otp-email'`, otpUser); err != nil {
		t.Fatal(err)
	}
	if got, err := read(otpUser, "otp"); err != nil || !slices.Equal(got, []string{"otp"}) {
		t.Fatal("restoring the identifier did not restore completability", got, err)
	}
	// The first user's TOTP factor was unconfirmed above and it has no OTP
	// factor: another user's confirmed OTP factor is not offered to it.
	if got, err := read(user, "otp", "totp"); err != nil || len(got) != 0 {
		t.Fatal("another user's OTP factor was offered", got, err)
	}
}
