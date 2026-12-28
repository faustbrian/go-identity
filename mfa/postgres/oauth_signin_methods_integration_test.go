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
	other, _ := f.prepare(t, "identity.password.signup")
	if got, err := read(other, "totp"); err != nil || len(got) != 0 {
		t.Fatal("a user without a factor was offered a method", got, err)
	}
	for _, offered := range [][]string{{"otp"}, {"security-key"}, {"recovery-code"}, {"totp", "totp"}, nil} {
		if got, err := read(user, offered...); err == nil || got != nil {
			t.Fatal("a method without an OAuth completion was read", offered, got)
		}
	}
	// A confirmed factor whose secret was erased cannot complete either.
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE identity_mfa.totp_factors SET encrypted_secret=NULL WHERE tenant_id='tenant-a' AND user_id=$1`, user); err == nil {
		if got, err := read(user, "totp"); err != nil || len(got) != 0 {
			t.Fatal("a confirmed TOTP factor without its secret was completable", got, err)
		}
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE identity_mfa.totp_factors SET state=1,confirmed_at=NULL WHERE tenant_id='tenant-a' AND user_id=$1`, user); err != nil {
		t.Fatal(err)
	}
	if got, err := read(user, "totp"); err != nil || len(got) != 0 {
		t.Fatal("an unconfirmed TOTP factor was completable", got, err)
	}
}
