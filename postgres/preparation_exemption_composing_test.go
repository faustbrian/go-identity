package postgres

import (
	"context"
	"strings"
	"testing"
)

// Each composing step keeps every statement of its legacy step and swaps only
// the whole-predicate replacement for one appended arm of its own purpose.
func TestPasswordOutputComposingStepsOnlyAppendTheirArm(t *testing.T) {
	for name, tc := range map[string]struct{ legacy, composing, purpose string }{
		"signup": {signupOutputDispositionSQL, signupOutputComposingSQL, signupOutputPurpose},
		"change": {passwordChangeOutputDispositionSQL, passwordChangeOutputComposingSQL, passwordChangeOutputPurpose},
		"reset":  {passwordResetCompletionOutputDispositionSQL, passwordResetCompletionOutputComposingSQL, passwordResetCompletionOutputPurpose},
		"phone":  {phoneResetCompletionOutputDispositionSQL, phoneResetCompletionOutputComposingSQL, phoneResetCompletionOutputPurpose},
	} {
		head, _, found := strings.Cut(tc.legacy, preparationReplaceMarker)
		if !found || !strings.Contains(tc.composing, head) {
			t.Fatal(name, "composing step dropped a legacy statement")
		}
		if strings.Contains(tc.composing, "CREATE TRIGGER identity_command_preparation_immutable") || strings.Count(tc.composing, "AND NOT ((") != 1 {
			t.Fatal(name, "composing step replaces the predicate or appends more than one arm")
		}
		if !strings.Contains(tc.composing, "OLD.purpose=''"+tc.purpose+"''") {
			t.Fatal(name, "composing step appends another purpose's exemption")
		}
	}
	if !strings.HasPrefix(phoneResetCompletionOutputComposingSQL, phoneResetWideningCheckSQL()) {
		t.Fatal("the phone step widens the password reset guard without first checking it")
	}
}

// The legacy ledger is the published steps byte for byte, with the composing
// sources' own validation steps.
func TestPasswordOutputLegacyLedgerMatchesPublishedSteps(t *testing.T) {
	ledger, err := UserAnonymizePasswordOutputLegacyLedger(context.Background())
	if err != nil || len(ledger) != 8 {
		t.Fatal(len(ledger), err)
	}
	for i, want := range []string{"identity_signup_output_disposition", "identity_signup_output_disposition_validate",
		"identity_password_change_output_disposition", "identity_password_change_output_disposition_validate",
		"identity_password_reset_output_disposition", "identity_password_reset_output_disposition_validate",
		"identity_phone_reset_output_disposition", "identity_phone_reset_output_disposition_validate"} {
		if ledger[i].Name() != want || int(ledger[i].Version()) != i+1 {
			t.Fatal("legacy ledger step", i, ledger[i].Name(), ledger[i].Version())
		}
	}
	if ledger[0].UpSQL() != signupOutputDispositionSQL {
		t.Fatal("legacy signup step is not the published bytes")
	}
}

// The phone step's known guard bodies are cut from the published steps; if
// the markers they are cut on ever moved, a body would come out empty or two
// would collapse into one, silently changing what the closed check admits.
func TestPhoneResetKnownGuardBodiesAreDistinct(t *testing.T) {
	bodies := phoneResetKnownGuardBodies()
	if len(bodies) != 4 {
		t.Fatal("expected four known guard bodies", len(bodies))
	}
	seen := map[string]bool{}
	for i, body := range bodies {
		if !strings.Contains(body, "BEGIN") || seen[body] {
			t.Fatal("known guard body is empty or repeated", i)
		}
		seen[body] = true
	}
}
