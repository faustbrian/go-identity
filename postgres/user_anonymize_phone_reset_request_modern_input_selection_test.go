package postgres

import "testing"

func TestModernPhoneResetSelectionRangeRequiresProvenance(t *testing.T) {
	base := PhonePasswordResetRequestPreparationProvenanceMigrationSource{Version: 10, ValidationVersion: 11}
	steps, err := (UserAnonymizePhoneResetRequestModernInputSelectionMigrationSource{Base: base, Version: 12}).Load(t.Context())
	if err != nil || len(steps) != 3 || steps[2].Version() != 12 || steps[2].DownSQL() != "" {
		t.Fatalf("expected the new index to extend the validated history: %v", err)
	}
}
