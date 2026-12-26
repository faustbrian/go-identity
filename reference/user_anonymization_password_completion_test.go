package reference

import "testing"

// PasswordCompletion implies every Password erasure sweep and its cutover
// history, since its residue gate reads them all.
func TestPasswordCompletionImpliesItsErasers(t *testing.T) {
	selected := UserAnonymizationConfiguration{PasswordCompletion: &UserAnonymizationPasswordCompletionConfig{CurrentKeyVersion: 1}}
	if !selected.passwordMaterialErasureSelected() || !selected.passwordSigninRecordSweepSelected() ||
		!selected.passwordReauthenticationRecordSweepSelected() || !selected.passwordMFAPrimarySweepSelected() {
		t.Fatal("password completion did not imply every erasure sweep")
	}
	if selected.passwordMaterialHistoryMode() != passwordMaterialCutover || selected.passwordSigninRecordHistoryMode() != passwordSigninRecordCutover ||
		selected.passwordReauthenticationRecordHistoryMode() != passwordReauthenticationRecordCutover || selected.passwordMFAPrimaryHistoryMode() != passwordMFAPrimaryCutover {
		t.Fatal("password completion did not imply every cutover history")
	}
	var unselected UserAnonymizationConfiguration
	if unselected.passwordMaterialErasureSelected() || unselected.passwordSigninRecordSweepSelected() ||
		unselected.passwordReauthenticationRecordSweepSelected() || unselected.passwordMFAPrimarySweepSelected() {
		t.Fatal("an unselected completion implied a sweep")
	}
	// A staged preparation cannot be selected beside the cutover it implies.
	for name, prepare := range map[string]func(*UserAnonymizationConfiguration){
		"reference_user_anonymization_password_material_history":                func(n *UserAnonymizationConfiguration) { n.PreparePasswordMaterialErasureHistory = true },
		"reference_user_anonymization_password_signin_record_history":           func(n *UserAnonymizationConfiguration) { n.PreparePasswordSigninRecordSweepHistory = true },
		"reference_user_anonymization_password_reauthentication_record_history": func(n *UserAnonymizationConfiguration) { n.PreparePasswordReauthenticationRecordSweepHistory = true },
		"reference_user_anonymization_password_mfa_primary_history":             func(n *UserAnonymizationConfiguration) { n.PreparePasswordMFAPrimarySweepHistory = true },
	} {
		n := selected
		prepare(&n)
		err := validateUserAnonymizationSelection(StoreConfiguration{UserAnonymization: &n})
		if field := refusedField(t, err); field != name {
			t.Fatal(name, field)
		}
	}
}

// A chain without PasswordCompletion composes but is reported: no cascade
// it admits can settle. Without a chain there is nothing to report.
func TestPasswordOwnerApplicationMissingIsReported(t *testing.T) {
	for name, test := range map[string]struct {
		state   userAnonymizationState
		missing bool
	}{
		"no chain":                {userAnonymizationState{}, false},
		"chain without password":  {userAnonymizationState{pendingStatus: true, emailApplication: true, phoneApplication: true}, true},
		"chain with password":     {userAnonymizationState{pendingStatus: true, emailApplication: true, phoneApplication: true, passwordCompletion: &passwordCompletionState{}}, false},
		"password selects itself": {userAnonymizationState{passwordCompletion: &passwordCompletionState{}}, false},
	} {
		if got := test.state.passwordOwnerApplicationMissing(); got != test.missing {
			t.Fatal(name, got)
		}
	}
}
