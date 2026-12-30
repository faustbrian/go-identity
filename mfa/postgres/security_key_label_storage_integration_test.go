//go:build integration

package mfapostgres

import (
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
)

// Rollout from a v60 database holding a live key and a live proof: the
// expand gives the existing key an empty label and label version 1 and
// bounds new writes before validation, the validation leaves both CHECKs
// validated, the row version CHECK stays row_version=2, and code on the
// previous schema keeps working: a proof issued before the upgrade still
// removes the key afterwards.
func TestSecurityKeyLabelMigrationUpgradePostgres(t *testing.T) {
	f := newSecurityKeyRemovalFixture(t, false)
	f.addConfirmedTOTP(t)
	installSecurityKeyDisableStorage(t, f.ctx, f.pool)
	live := f.proof(t, "label-upgrade-live", f.target, 1)
	update := func(set string, value any) error {
		t.Helper()
		_, err := f.pool.Raw().Exec(f.ctx, `UPDATE identity_mfa.security_key_factors SET `+set+`=$2 WHERE tenant_id='tenant-a' AND factor_id=$1`, string(f.target), value)
		return err
	}
	if err := applySecurityKeyDisableStep(t, f.ctx, f.pool, securityKeyLabelExpandSQL); err != nil {
		t.Fatal("expand", err)
	}
	var existing string
	var version int64
	var validated int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT f.label,f.label_version,(SELECT count(*) FROM pg_catalog.pg_constraint c WHERE c.conrelid='identity_mfa.security_key_factors'::regclass AND c.convalidated AND c.conname IN('security_key_factors_label','security_key_factors_label_version'))
 FROM identity_mfa.security_key_factors f WHERE f.tenant_id='tenant-a' AND f.factor_id=$1`, string(f.target)).Scan(&existing, &version, &validated); err != nil || existing != "" || version != 1 || validated != 0 {
		t.Fatal("the expand did not add the defaulted columns with NOT VALID CHECKs", existing, version, validated, err)
	}
	for name, c := range map[string]struct {
		set        string
		value      any
		constraint string
	}{
		"too long":      {"label", strings.Repeat("a", 129), "security_key_factors_label"},
		"control":       {"label", "a\nb", "security_key_factors_label"},
		"label version": {"label_version", 0, "security_key_factors_label_version"},
		"row version":   {"row_version", 3, "security_key_factors_row_version_check"},
	} {
		if got := violated(update(c.set, c.value)); got != c.constraint {
			t.Fatal("a new write was not bounded:", name, got)
		}
	}
	if err := applySecurityKeyDisableStep(t, f.ctx, f.pool, securityKeyLabelValidateSQL); err != nil {
		t.Fatal("validate", err)
	}
	var definition string
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT (SELECT count(*) FROM pg_catalog.pg_constraint WHERE conrelid='identity_mfa.security_key_factors'::regclass AND convalidated AND conname IN('security_key_factors_label','security_key_factors_label_version')),
 (SELECT pg_catalog.pg_get_constraintdef(oid) FROM pg_catalog.pg_constraint WHERE conrelid='identity_mfa.security_key_factors'::regclass AND conname='security_key_factors_row_version_check')`).Scan(&validated, &definition); err != nil || validated != 2 || !strings.Contains(definition, "= (2)::numeric") {
		t.Fatal("the validation did not leave both CHECKs validated beside the unchanged row version CHECK", validated, definition, err)
	}
	if err := update("label", strings.Repeat("a", 128)); err != nil {
		t.Fatal("a label at the bound was refused", err)
	}
	if err := update("label_version", 2); err != nil {
		t.Fatal("an advanced label version was refused", err)
	}
	if err := update("label", ""); err != nil {
		t.Fatal(err)
	}
	out, err := f.remove(t, "label-upgrade-remove", f.target, 2, live)
	if err != nil || out.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("a proof issued before the upgrade no longer removes the key", err)
	}
}
