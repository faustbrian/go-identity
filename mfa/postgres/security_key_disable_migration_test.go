package mfapostgres

import (
	"strings"
	"testing"
)

// The disable storage replaces three CHECKs by expand, validate and cutover:
// the new CHECKs are added NOT VALID under new names, validated in a separate
// step, and only the cutover drops the old ones, after checking that the new
// ones are validated.
func TestSecurityKeyDisableMigrationSourceExpandsValidatesThenCutsOver(t *testing.T) {
	native := RecoveryMigrationSource{Base: TOTPFactorMigrationSource{Base: ContinuationMigrationSource{Base: MigrationSource{Version: 1}, Version: 2}, Version: 3}, Version: 4}
	confirmed := SecurityKeyFactorMigrationSource{Base: SecurityKeyEnrollmentMigrationSource{Base: FactorReferenceMigrationSource{Base: native, Version: 5}, Version: 6}, IndexVersion: 7, Version: 8}
	proofs := SecurityKeyStepUpMigrationSource{Base: confirmed, Version: 9}
	targets := SecurityKeyStepUpTargetMigrationSource{Base: proofs, Version: 10, ValidationVersion: 11}
	effects := SecurityKeyFactorUpdateMigrationSource{Base: targets, Version: 12}
	before, err := effects.Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	after, err := (SecurityKeyDisableMigrationSource{Base: effects, Version: 13, ValidationVersion: 14, CutoverVersion: 15}).Load(t.Context())
	if err != nil || len(after) != len(before)+3 {
		t.Fatal("security-key disable storage unavailable", err)
	}
	for i, old := range before {
		if after[i] != old {
			t.Fatal("shipped history changed")
		}
	}
	expand, validate, cutover := after[len(before)], after[len(before)+1], after[len(before)+2]
	for i, step := range []struct {
		name string
		sql  string
	}{{"identity_mfa_security_key_disable", expand.UpSQL()}, {"identity_mfa_security_key_disable_validate", validate.UpSQL()}, {"identity_mfa_security_key_disable_cutover", cutover.UpSQL()}} {
		if after[len(before)+i].Name() != step.name || after[len(before)+i].DownSQL() != "" || !strings.HasPrefix(step.sql, "SET LOCAL lock_timeout") {
			t.Fatal("disable storage is not three forward-only bounded steps", step.name)
		}
	}
	e, v, c := expand.UpSQL(), validate.UpSQL(), cutover.UpSQL()
	if strings.Count(e, "NOT VALID") != 4 || strings.Contains(e, "VALIDATE") || strings.Contains(e, "DROP") {
		t.Fatal("the expand step validates or drops")
	}
	for _, line := range strings.Split(e, "\n") {
		if strings.Contains(line, "ADD COLUMN") && strings.Contains(line, "CHECK") {
			t.Fatal("an expand-step column carries an inline CHECK", line)
		}
	}
	if strings.Count(v, "VALIDATE CONSTRAINT") != 4 || strings.Contains(v, "DROP") || strings.Contains(v, "ADD") {
		t.Fatal("the validate step does more than validate the four new CHECKs")
	}
	if strings.Count(c, "DROP CONSTRAINT") != 3 || strings.Count(c, "RENAME CONSTRAINT") != 3 || !strings.Contains(c, "convalidated") || !strings.Contains(c, "RAISE EXCEPTION") || strings.Contains(c, "ADD") {
		t.Fatal("the cutover does not drop exactly the old CHECKs after checking the new ones and rename the new ones")
	}
	for _, rename := range []string{
		"RENAME CONSTRAINT security_key_factor_verifications_used_purpose_v2 TO security_key_factor_verifications_used_purpose_check",
		"RENAME CONSTRAINT security_key_factor_verifications_target_use_v2 TO security_key_factor_verifications_target_use;",
		"RENAME CONSTRAINT security_key_factor_update_effects_purpose_v2 TO security_key_factor_update_effects_purpose_check",
	} {
		if !strings.Contains(c, rename) {
			t.Fatal("the cutover does not restore a canonical name", rename)
		}
	}
	if strings.Index(c, "RENAME") < strings.LastIndex(c, "DROP CONSTRAINT security_key_factor_verifications_target_use") {
		t.Fatal("a replacement is renamed before the old CHECK it replaces is dropped")
	}
	for _, old := range []string{"security_key_factor_verifications_used_purpose_check", "security_key_factor_verifications_target_use;", "security_key_factor_update_effects_purpose_check"} {
		if !strings.Contains(c, old) || strings.Contains(e, old) || strings.Contains(v, old) {
			t.Fatal("an old CHECK is dropped outside the cutover", old)
		}
	}
	for _, source := range []SecurityKeyDisableMigrationSource{{}, {Base: targets, Version: 13, ValidationVersion: 14, CutoverVersion: 15}, {Base: effects, Version: 12, ValidationVersion: 14, CutoverVersion: 15}, {Base: effects, Version: 13, ValidationVersion: 13, CutoverVersion: 15}, {Base: effects, Version: 13, ValidationVersion: 14, CutoverVersion: 14}} {
		if history, err := source.Load(t.Context()); err == nil || history != nil {
			t.Fatal("a malformed disable storage source loaded")
		}
	}
}
