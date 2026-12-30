package mfapostgres

import (
	"strings"
	"testing"
)

// The label storage is two forward-only bounded steps after the disable
// cutover: two defaulted columns with their CHECKs added NOT VALID, then a
// step that only validates them. The row version CHECK is untouched.
func TestSecurityKeyLabelMigrationSourceExpandsThenValidates(t *testing.T) {
	native := RecoveryMigrationSource{Base: TOTPFactorMigrationSource{Base: ContinuationMigrationSource{Base: MigrationSource{Version: 1}, Version: 2}, Version: 3}, Version: 4}
	confirmed := SecurityKeyFactorMigrationSource{Base: SecurityKeyEnrollmentMigrationSource{Base: FactorReferenceMigrationSource{Base: native, Version: 5}, Version: 6}, IndexVersion: 7, Version: 8}
	proofs := SecurityKeyStepUpMigrationSource{Base: confirmed, Version: 9}
	targets := SecurityKeyStepUpTargetMigrationSource{Base: proofs, Version: 10, ValidationVersion: 11}
	effects := SecurityKeyFactorUpdateMigrationSource{Base: targets, Version: 12}
	disable := SecurityKeyDisableMigrationSource{Base: effects, Version: 13, ValidationVersion: 14, CutoverVersion: 15}
	before, err := disable.Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	after, err := (SecurityKeyLabelMigrationSource{Base: disable, Version: 16, ValidationVersion: 17}).Load(t.Context())
	if err != nil || len(after) != len(before)+2 {
		t.Fatal("security-key label storage unavailable", err)
	}
	for i, old := range before {
		if after[i] != old {
			t.Fatal("shipped history changed")
		}
	}
	expand, validate := after[len(before)], after[len(before)+1]
	for _, step := range []struct {
		got  string
		name string
		sql  string
	}{{expand.Name(), "identity_mfa_security_key_label", expand.UpSQL()}, {validate.Name(), "identity_mfa_security_key_label_validate", validate.UpSQL()}} {
		if step.got != step.name || !strings.HasPrefix(step.sql, "SET LOCAL lock_timeout") {
			t.Fatal("label storage is not two bounded steps", step.got)
		}
	}
	if expand.DownSQL() != "" || validate.DownSQL() != "" {
		t.Fatal("label storage supplies a downgrade")
	}
	e, v := expand.UpSQL(), validate.UpSQL()
	if !strings.Contains(e, "ADD COLUMN label text NOT NULL DEFAULT '',") || !strings.Contains(e, "ADD COLUMN label_version bigint NOT NULL DEFAULT 1,") || strings.Count(e, "NOT VALID") != 2 || strings.Contains(e, "VALIDATE") || strings.Contains(e, "UPDATE ") || strings.Contains(e, "DROP") {
		t.Fatal("the expand step is not two defaulted columns with NOT VALID CHECKs")
	}
	for _, line := range strings.Split(e, "\n") {
		if strings.Contains(line, "ADD COLUMN") && strings.Contains(line, "CHECK") {
			t.Fatal("a label column carries an inline CHECK", line)
		}
	}
	if strings.Count(v, "VALIDATE CONSTRAINT") != 2 || !strings.Contains(v, "security_key_factors_label;") || !strings.Contains(v, "security_key_factors_label_version;") || strings.Contains(v, "ADD") || strings.Contains(v, "DROP") {
		t.Fatal("the validate step does more than validate the two new CHECKs")
	}
	if strings.Contains(e+v, "row_version") {
		t.Fatal("the label storage touches the fenced row version")
	}
	for _, source := range []SecurityKeyLabelMigrationSource{{}, {Base: effects, Version: 16, ValidationVersion: 17}, {Base: disable, Version: 15, ValidationVersion: 17}, {Base: disable, Version: 16, ValidationVersion: 16}} {
		if history, err := source.Load(t.Context()); err == nil || history != nil {
			t.Fatal("a malformed label storage source loaded")
		}
	}
}
