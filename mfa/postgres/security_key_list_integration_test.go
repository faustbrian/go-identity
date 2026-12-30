//go:build integration

package mfapostgres

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-identity/mfa"
)

// The security-key list reader adds the account's keys to the TOTP
// inventory in factor-ID order with TOTP's fields: a confirmed key is
// active with its enrollment's creation time and row version, its label
// and the version two renames advanced appear once the label storage
// exists, an unexpired unconfirmed
// enrollment is pending and an expired one is hidden. Without it the TOTP
// reader refuses an account whose active count includes a key.
func TestSecurityKeyListPostgres(t *testing.T) {
	f := newSecurityKeyRemovalFixture(t, false)
	base, err := newTOTPListReader(&totpEnrollmentState{method: "totp", pool: f.pool, config: TOTPEnrollmentConfig{MaximumDuration: time.Second}}, factorListSQL)
	if err != nil {
		t.Fatal(err)
	}
	q := mfa.FactorListQuery{TenantID: "tenant-a", UserID: "user-a"}
	if _, err := base.ReadFactors(f.ctx, q); err == nil {
		t.Fatal("the TOTP-only reader listed an account holding a security key")
	}
	reader, err := NewSecurityKeyListReader(base, f.enrollment)
	if err != nil {
		t.Fatal(err)
	}
	if again, err := NewSecurityKeyListReader(reader, f.enrollment); err == nil || again != nil {
		t.Fatal("the security-key rows were added twice")
	}
	var created time.Time
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT created_at FROM identity_mfa.security_key_enrollments WHERE tenant_id='tenant-a' AND factor_id=$1`, string(f.target)).Scan(&created); err != nil {
		t.Fatal(err)
	}
	read := func(name string) []mfa.FactorProjection {
		t.Helper()
		out, err := reader.ReadFactors(f.ctx, q)
		if err != nil {
			t.Fatal(name, err)
		}
		return out.Factors
	}
	if got := read("key only"); len(got) != 1 || got[0].ID != f.target || got[0].Method != "security-key" || got[0].State != mfa.FactorActive || got[0].Version != 2 || got[0].Label != "" || !got[0].CreatedAt.Equal(created) {
		t.Fatal("the confirmed key is not listed as active with TOTP's fields", got)
	}
	f.addConfirmedTOTP(t)
	got := read("beside TOTP")
	if len(got) != 2 || !slices.IsSortedFunc(got, func(a, b mfa.FactorProjection) int { return strings.Compare(string(a.ID), string(b.ID)) }) || !slices.ContainsFunc(got, func(p mfa.FactorProjection) bool { return p.Method == "totp" && p.State == mfa.FactorActive }) {
		t.Fatal("the key and the TOTP factor are not both listed in factor-ID order", got)
	}
	installSecurityKeyDisableStorage(t, f.ctx, f.pool)
	for _, sql := range []string{securityKeyLabelExpandSQL, securityKeyLabelValidateSQL} {
		if err := applySecurityKeyDisableStep(t, f.ctx, f.pool, sql); err != nil {
			t.Fatal("label storage", err)
		}
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE identity_mfa.security_key_factors SET label='Work key',label_version=3 WHERE tenant_id='tenant-a' AND factor_id=$1`, string(f.target)); err != nil {
		t.Fatal(err)
	}
	if got := read("labelled"); !slices.ContainsFunc(got, func(p mfa.FactorProjection) bool { return p.ID == f.target && p.Label == "Work key" && p.Version == 4 }) {
		t.Fatal("the key's label and its renamed version are not listed", got)
	}
	// Leave only the enrollment, as before confirmation: unexpired it is
	// pending, expired it is hidden.
	if _, err := f.pool.Raw().Exec(f.ctx, `DELETE FROM identity_mfa.security_key_factors WHERE tenant_id='tenant-a' AND factor_id=$1`, string(f.target)); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE identity_mfa.factor_authorities SET active_factors=1 WHERE tenant_id='tenant-a' AND user_id='user-a'`); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE identity_mfa.security_key_enrollments SET created_at=clock_timestamp()-interval '1 minute',expires_at=clock_timestamp()+interval '5 minutes' WHERE tenant_id='tenant-a' AND factor_id=$1`, string(f.target)); err != nil {
		t.Fatal(err)
	}
	if got := read("pending"); !slices.ContainsFunc(got, func(p mfa.FactorProjection) bool {
		return p.ID == f.target && p.Method == "security-key" && p.State == mfa.FactorPending && p.Version == 1 && p.Label == ""
	}) || len(got) != 2 {
		t.Fatal("an unexpired unconfirmed key is not listed as pending", got)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE identity_mfa.security_key_enrollments SET created_at=clock_timestamp()-interval '10 minutes',expires_at=clock_timestamp()-interval '5 minutes' WHERE tenant_id='tenant-a' AND factor_id=$1`, string(f.target)); err != nil {
		t.Fatal(err)
	}
	if got := read("expired"); len(got) != 1 || got[0].Method != "totp" {
		t.Fatal("an expired unconfirmed key is listed", got)
	}
}
