package anonymous_test

import (
	"encoding"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"testing"

	"github.com/faustbrian/go-identity/anonymous"
)

// TestRedactedValuesNeverDisclose proves every custody-bearing value prints
// only its fixed redaction marker under each fmt verb, logs that marker, and
// refuses JSON and text encoding with ErrDisclosure.
func TestRedactedValuesNeverDisclose(t *testing.T) {
	type encoder interface {
		json.Marshaler
		encoding.TextMarshaler
	}
	for _, tc := range []struct {
		value  encoder
		marker string
		logs   bool
	}{
		{anonymous.SigninResult{}, "anonymous.SigninResult(redacted)", true},
		{anonymous.DeletionResult{}, "anonymous.DeletionResult(redacted)", false},
		{anonymous.DeletionRecoveryRequest{}, "anonymous.DeletionRecoveryRequest(redacted)", false},
		{anonymous.DeletionRequest{}, "anonymous.DeletionRequest(redacted)", true},
		{anonymous.MergePlan{}, "anonymous.MergePlan(redacted)", true},
		{anonymous.Conflict{}, "anonymous.Conflict(redacted)", true},
		{anonymous.Policy{}, "anonymous.Policy(redacted)", true},
		{anonymous.AnonymousSubject{}, "anonymous.AnonymousSubject(redacted)", true},
		{anonymous.SubjectSpec{}, "anonymous.SubjectSpec(redacted)", false},
		{anonymous.UpgradeRequest{}, "anonymous.UpgradeRequest(redacted)", true},
		{anonymous.UpgradeResult{}, "anonymous.UpgradeResult(redacted)", false},
		{anonymous.UpgradeRecoveryRequest{}, "anonymous.UpgradeRecoveryRequest(redacted)", false},
		{anonymous.UpgradeRecord{}, "anonymous.UpgradeRecord(redacted)", true},
		{anonymous.UpgradeNotificationResult{}, "anonymous.UpgradeNotificationResult(redacted)", true},
		{&anonymous.UpgradeNotifier{}, "anonymous.UpgradeNotifier(redacted)", false},
		{anonymous.SigninRequest{}, "anonymous.SigninRequest(redacted)", true},
		{anonymous.SigninRecovery{}, "anonymous.SigninRecovery(redacted)", true},
		{anonymous.SigninRecoveryRequest{}, "anonymous.SigninRecoveryRequest(redacted)", true},
	} {
		for _, verb := range []string{"%v", "%+v", "%#v", "%s"} {
			if got := fmt.Sprintf(verb, tc.value); got != tc.marker {
				t.Fatalf("%s printed %q under %s", tc.marker, got, verb)
			}
		}
		if out, err := tc.value.MarshalJSON(); out != nil || !errors.Is(err, anonymous.ErrDisclosure) {
			t.Fatal("JSON encoding disclosed", tc.marker, err)
		}
		if out, err := json.Marshal(tc.value); out != nil || !errors.Is(err, anonymous.ErrDisclosure) {
			t.Fatal("encoding/json bypassed the refusal", tc.marker, err)
		}
		if out, err := tc.value.MarshalText(); out != nil || !errors.Is(err, anonymous.ErrDisclosure) {
			t.Fatal("text encoding disclosed", tc.marker, err)
		}
		valuer, ok := tc.value.(slog.LogValuer)
		if ok != tc.logs {
			t.Fatal("LogValue presence changed", tc.marker, ok)
		}
		if ok && valuer.LogValue().String() != tc.marker {
			t.Fatal("log value disclosed", tc.marker, valuer.LogValue().String())
		}
	}
}

// TestErrorMessagesAreStableClassifications pins each exported error to its
// fixed, payload-free code.
func TestErrorMessagesAreStableClassifications(t *testing.T) {
	for err, want := range map[anonymous.Error]string{
		anonymous.ErrInvalidInput:  "identity.anonymous.invalid_input",
		anonymous.ErrInactive:      "identity.anonymous.inactive",
		anonymous.ErrDisclosure:    "identity.anonymous.disclosure_forbidden",
		anonymous.ErrSubjectAbsent: "identity.anonymous.subject_absent",
		anonymous.ErrUpgradeHook:   "identity.anonymous.upgrade_hook_failed",
	} {
		if err.Error() != want {
			t.Fatal("error classification changed", want, err.Error())
		}
	}
}
