package passwordpostgres

import (
	"bytes"
	"encoding"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"

	"github.com/faustbrian/go-identity/password"
)

// TestHoldersRedactEveryOutput pins that each holder of key material prints,
// logs and encodes only its redacted name.
func TestHoldersRedactEveryOutput(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		value any
		want  string
	}{
		{AnonymizedPasswordCompletion{}, "passwordpostgres.AnonymizedPasswordCompletion(redacted)"},
		{SecurityKeyContinuationLane{}, "passwordpostgres.SecurityKeyContinuationLane(redacted)"},
		{SecurityKeyContinuations{}, "passwordpostgres.SecurityKeyContinuations(redacted)"},
		{SecurityKeyContinuationsConfig{}, "passwordpostgres.SecurityKeyContinuationsConfig(redacted)"},
		{firstPasswordService{}, "passwordpostgres.firstPasswordService(redacted)"},
		{oauthFirstPasswordService{}, "passwordpostgres.oauthFirstPasswordService(redacted)"},
		{passwordSecurityKeyCompletionState{}, "passwordpostgres.passwordSecurityKeyCompletionState(redacted)"},
		{passwordSecurityKeyContinuationConfig{}, "passwordpostgres.passwordSecurityKeyContinuationConfig(redacted)"},
		{passwordSecurityKeyContinuationSource{}, "passwordpostgres.passwordSecurityKeyContinuationSource(redacted)"},
		{phoneResetCompletionService{}, "passwordpostgres.phoneResetCompletionService(redacted)"},
		{phoneResetKeyPhase{}, "passwordpostgres.phoneResetKeyPhase(redacted)"},
		{phoneResetRequestPhase{}, "passwordpostgres.phoneResetRequestPhase(redacted)"},
		{phoneResetRequestService{}, "passwordpostgres.phoneResetRequestService(redacted)"},
		{phoneResetSuppressedPhase{}, "passwordpostgres.phoneResetSuppressedPhase(redacted)"},
		{resetCompletionPhase{}, "passwordpostgres.resetCompletionPhase(redacted)"},
		{resetRequestPhase{}, "passwordpostgres.resetRequestPhase(redacted)"},
		{resetRequestRuntime{}, "passwordpostgres.resetRequestRuntime(redacted)"},
		{signinMFAChallengePhase{}, "passwordpostgres.signinMFAChallengePhase(redacted)"},
		{signinMFAComposition{}, "passwordpostgres.signinMFAComposition(redacted)"},
		{signinPhase{}, "passwordpostgres.signinPhase(redacted)"},
		{signupExecution{}, "passwordpostgres.signupExecution(redacted)"},
		{signupExecutionPreparation{}, "passwordpostgres.signupExecutionPreparation(redacted)"},
		{signupGenerationPreparation{}, "passwordpostgres.signupGenerationPreparation(redacted)"},
		{signupPhase{}, "passwordpostgres.signupPhase(redacted)"},
		{emailCurrentAddressProfile{}, "passwordpostgres.emailCurrentAddressProfile(redacted)"},
		{phonePasswordRecoverySource{}, "passwordpostgres.phonePasswordRecoverySource(redacted)"},
		{resetRequestDeliveryPreparation{}, "passwordpostgres.resetRequestDeliveryPreparation(redacted)"},
		{signupDeliveryPreparation{}, "passwordpostgres.signupDeliveryPreparation(redacted)"},
		{SecurityKeyActivationPrimaryRequest{}, "passwordpostgres.SecurityKeyActivationPrimaryRequest(redacted)"},
		{emailPrimaryCustody{}, "passwordpostgres.emailPrimaryCustody(redacted)"},
		{emailRemovalPhase{}, "passwordpostgres.emailRemovalPhase(redacted)"},
		{keyedEmailInvocation{}, "passwordpostgres.keyedEmailInvocation(redacted)"},
		{mfaEnablePrimaryCustody{}, "passwordpostgres.mfaEnablePrimaryCustody(redacted)"},
		{passwordSecurityKeyContinuationInput{}, "passwordpostgres.passwordSecurityKeyContinuationInput(redacted)"},
		{phoneChangeSendPhase{}, "passwordpostgres.phoneChangeSendPhase(redacted)"},
		{phoneChangeUpdatePhase{}, "passwordpostgres.phoneChangeUpdatePhase(redacted)"},
		{phoneEnrollmentOutput{}, "passwordpostgres.phoneEnrollmentOutput(redacted)"},
		{phoneEnrollmentPhase{}, "passwordpostgres.phoneEnrollmentPhase(redacted)"},
		{phoneRemovalPhase{}, "passwordpostgres.phoneRemovalPhase(redacted)"},
		{resetSendKey{}, "passwordpostgres.resetSendKey(redacted)"},
		{securityKeyCompletionPhase{}, "passwordpostgres.securityKeyCompletionPhase(redacted)"},
		{usernameRenamePhase{}, "passwordpostgres.usernameRenamePhase(redacted)"},
		{verificationMFAChallengePhase{}, "passwordpostgres.verificationMFAChallengePhase(redacted)"},
		{verificationMFAInput{}, "passwordpostgres.verificationMFAInput(redacted)"},
		{&verificationSigninPhase{}, "passwordpostgres.verificationSigninPhase(redacted)"},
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
	if out, err := json.Marshal(value); out != nil || !errors.Is(err, password.ErrSensitiveSerialization) {
		t.Errorf("json.Marshal = %q, %v", out, err)
	}
	marshaler, ok := value.(encoding.TextMarshaler)
	if !ok {
		t.Errorf("%T has no MarshalText", value)
		return
	}
	if out, err := marshaler.MarshalText(); out != nil || !errors.Is(err, password.ErrSensitiveSerialization) {
		t.Errorf("MarshalText = %q, %v", out, err)
	}
}
