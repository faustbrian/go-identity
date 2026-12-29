package mfapostgres

import (
	"bytes"
	"encoding"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"

	"github.com/faustbrian/go-identity/session"
)

// TestHoldersRedactEveryOutput pins that each holder of key material prints,
// logs and encodes only its redacted name.
func TestHoldersRedactEveryOutput(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		value any
		want  string
	}{
		{UserAnonymizeMFACompletion{}, "mfapostgres.UserAnonymizeMFACompletion(redacted)"},
		{activeStepUpState{}, "mfapostgres.activeStepUpState(redacted)"},
		{&securityKeyAssertionState{}, "mfapostgres.securityKeyAssertionState(redacted)"},
		{&securityKeyEnrollmentState{}, "mfapostgres.securityKeyEnrollmentState(redacted)"},
		{&securityKeyStepUpState{}, "mfapostgres.securityKeyStepUpState(redacted)"},
		{&SecurityKeyStepUpProofEraser{}, "mfapostgres.SecurityKeyStepUpProofEraser(redacted)"},
		{totpEnrollmentState{}, "mfapostgres.totpEnrollmentState(redacted)"},
		{SecurityKeyAssertionConfig{}, "mfapostgres.SecurityKeyAssertionConfig(redacted)"},
		{adminMFARecoveryIssueDeliveryPreparation{}, "mfapostgres.adminMFARecoveryIssueDeliveryPreparation(redacted)"},
		{activeStepUpPhase{}, "mfapostgres.activeStepUpPhase(redacted)"},
		{factorUpdateOutput{}, "mfapostgres.factorUpdateOutput(redacted)"},
		{factorUpdatePhase{}, "mfapostgres.factorUpdatePhase(redacted)"},
		{otpActivePhase{}, "mfapostgres.otpActivePhase(redacted)"},
		{otpActiveState{}, "mfapostgres.otpActiveState(redacted)"},
		{recoveryRegenerationOutput{}, "mfapostgres.recoveryRegenerationOutput(redacted)"},
		{recoveryRegenerationPhase{}, "mfapostgres.recoveryRegenerationPhase(redacted)"},
		{securityKeyActivationPhase{}, "mfapostgres.securityKeyActivationPhase(redacted)"},
		{securityKeyAssertionPhase{}, "mfapostgres.securityKeyAssertionPhase(redacted)"},
		{securityKeyOptionsPhase{}, "mfapostgres.securityKeyOptionsPhase(redacted)"},
		{totpEnrollmentOutput{}, "mfapostgres.totpEnrollmentOutput(redacted)"},
		{totpEnrollmentRestored{}, "mfapostgres.totpEnrollmentRestored(redacted)"},
		{totpURIOutput{}, "mfapostgres.totpURIOutput(redacted)"},
		{totpURIPhase{}, "mfapostgres.totpURIPhase(redacted)"},
		{trustedDeviceRevokePhase{}, "mfapostgres.trustedDeviceRevokePhase(redacted)"},
	} {
		t.Run(tc.want, func(t *testing.T) {
			t.Parallel()
			assertHolderRedacted(t, tc.value, tc.want)
		})
	}
}

func assertHolderRedacted(t *testing.T, value any, want string) {
	t.Helper()
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%d"} {
		if got := fmt.Sprintf(verb, value); got != want {
			t.Errorf("Sprintf(%s) = %q, want %q", verb, got, want)
		}
	}
	var text, structured bytes.Buffer
	slog.New(slog.NewTextHandler(&text, nil)).Info("m", "v", value)
	slog.New(slog.NewJSONHandler(&structured, nil)).Info("m", "v", value)
	if !strings.Contains(text.String(), "v="+want) || !strings.Contains(structured.String(), `"v":"`+want+`"`) {
		t.Errorf("slog text %q, json %q, want %q", text.String(), structured.String(), want)
	}
	if out, err := json.Marshal(value); out != nil || !errors.Is(err, session.ErrSecretSerialization) {
		t.Errorf("json.Marshal = %q, %v", out, err)
	}
	marshaler, ok := value.(encoding.TextMarshaler)
	if !ok {
		t.Errorf("%T has no MarshalText", value)
		return
	}
	if out, err := marshaler.MarshalText(); out != nil || !errors.Is(err, session.ErrSecretSerialization) {
		t.Errorf("MarshalText = %q, %v", out, err)
	}
}
