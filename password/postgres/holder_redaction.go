package passwordpostgres

import (
	"fmt"
	"io"
	"log/slog"

	"github.com/faustbrian/go-identity/password"
)

// The types below hold key material, or a value that redacts it, in an
// unexported field. fmt prints an unexported field raw without calling its
// Format, so each holder redacts itself and refuses JSON and text.

func (AnonymizedPasswordCompletion) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "passwordpostgres.AnonymizedPasswordCompletion(redacted)")
}
func (AnonymizedPasswordCompletion) LogValue() slog.Value {
	return slog.StringValue("passwordpostgres.AnonymizedPasswordCompletion(redacted)")
}
func (AnonymizedPasswordCompletion) MarshalJSON() ([]byte, error) {
	return nil, password.ErrSensitiveSerialization
}
func (AnonymizedPasswordCompletion) MarshalText() ([]byte, error) {
	return nil, password.ErrSensitiveSerialization
}

func (SecurityKeyContinuationLane) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "passwordpostgres.SecurityKeyContinuationLane(redacted)")
}
func (SecurityKeyContinuationLane) LogValue() slog.Value {
	return slog.StringValue("passwordpostgres.SecurityKeyContinuationLane(redacted)")
}
func (SecurityKeyContinuationLane) MarshalJSON() ([]byte, error) {
	return nil, password.ErrSensitiveSerialization
}
func (SecurityKeyContinuationLane) MarshalText() ([]byte, error) {
	return nil, password.ErrSensitiveSerialization
}

func (SecurityKeyContinuations) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "passwordpostgres.SecurityKeyContinuations(redacted)")
}
func (SecurityKeyContinuations) LogValue() slog.Value {
	return slog.StringValue("passwordpostgres.SecurityKeyContinuations(redacted)")
}
func (SecurityKeyContinuations) MarshalJSON() ([]byte, error) {
	return nil, password.ErrSensitiveSerialization
}
func (SecurityKeyContinuations) MarshalText() ([]byte, error) {
	return nil, password.ErrSensitiveSerialization
}

func (SecurityKeyContinuationsConfig) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "passwordpostgres.SecurityKeyContinuationsConfig(redacted)")
}
func (SecurityKeyContinuationsConfig) LogValue() slog.Value {
	return slog.StringValue("passwordpostgres.SecurityKeyContinuationsConfig(redacted)")
}
func (SecurityKeyContinuationsConfig) MarshalJSON() ([]byte, error) {
	return nil, password.ErrSensitiveSerialization
}
func (SecurityKeyContinuationsConfig) MarshalText() ([]byte, error) {
	return nil, password.ErrSensitiveSerialization
}

func (firstPasswordService) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "passwordpostgres.firstPasswordService(redacted)")
}
func (firstPasswordService) LogValue() slog.Value {
	return slog.StringValue("passwordpostgres.firstPasswordService(redacted)")
}
func (firstPasswordService) MarshalJSON() ([]byte, error) {
	return nil, password.ErrSensitiveSerialization
}
func (firstPasswordService) MarshalText() ([]byte, error) {
	return nil, password.ErrSensitiveSerialization
}

func (oauthFirstPasswordService) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "passwordpostgres.oauthFirstPasswordService(redacted)")
}
func (oauthFirstPasswordService) LogValue() slog.Value {
	return slog.StringValue("passwordpostgres.oauthFirstPasswordService(redacted)")
}
func (oauthFirstPasswordService) MarshalJSON() ([]byte, error) {
	return nil, password.ErrSensitiveSerialization
}
func (oauthFirstPasswordService) MarshalText() ([]byte, error) {
	return nil, password.ErrSensitiveSerialization
}

func (passwordSecurityKeyCompletionState) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "passwordpostgres.passwordSecurityKeyCompletionState(redacted)")
}
func (passwordSecurityKeyCompletionState) LogValue() slog.Value {
	return slog.StringValue("passwordpostgres.passwordSecurityKeyCompletionState(redacted)")
}
func (passwordSecurityKeyCompletionState) MarshalJSON() ([]byte, error) {
	return nil, password.ErrSensitiveSerialization
}
func (passwordSecurityKeyCompletionState) MarshalText() ([]byte, error) {
	return nil, password.ErrSensitiveSerialization
}

func (passwordSecurityKeyContinuationConfig) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "passwordpostgres.passwordSecurityKeyContinuationConfig(redacted)")
}
func (passwordSecurityKeyContinuationConfig) LogValue() slog.Value {
	return slog.StringValue("passwordpostgres.passwordSecurityKeyContinuationConfig(redacted)")
}
func (passwordSecurityKeyContinuationConfig) MarshalJSON() ([]byte, error) {
	return nil, password.ErrSensitiveSerialization
}
func (passwordSecurityKeyContinuationConfig) MarshalText() ([]byte, error) {
	return nil, password.ErrSensitiveSerialization
}

func (passwordSecurityKeyContinuationSource) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "passwordpostgres.passwordSecurityKeyContinuationSource(redacted)")
}
func (passwordSecurityKeyContinuationSource) LogValue() slog.Value {
	return slog.StringValue("passwordpostgres.passwordSecurityKeyContinuationSource(redacted)")
}
func (passwordSecurityKeyContinuationSource) MarshalJSON() ([]byte, error) {
	return nil, password.ErrSensitiveSerialization
}
func (passwordSecurityKeyContinuationSource) MarshalText() ([]byte, error) {
	return nil, password.ErrSensitiveSerialization
}

func (phoneResetCompletionService) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "passwordpostgres.phoneResetCompletionService(redacted)")
}
func (phoneResetCompletionService) LogValue() slog.Value {
	return slog.StringValue("passwordpostgres.phoneResetCompletionService(redacted)")
}
func (phoneResetCompletionService) MarshalJSON() ([]byte, error) {
	return nil, password.ErrSensitiveSerialization
}
func (phoneResetCompletionService) MarshalText() ([]byte, error) {
	return nil, password.ErrSensitiveSerialization
}

func (phoneResetKeyPhase) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "passwordpostgres.phoneResetKeyPhase(redacted)")
}
func (phoneResetKeyPhase) LogValue() slog.Value {
	return slog.StringValue("passwordpostgres.phoneResetKeyPhase(redacted)")
}
func (phoneResetKeyPhase) MarshalJSON() ([]byte, error) {
	return nil, password.ErrSensitiveSerialization
}
func (phoneResetKeyPhase) MarshalText() ([]byte, error) {
	return nil, password.ErrSensitiveSerialization
}

func (phoneResetRequestPhase) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "passwordpostgres.phoneResetRequestPhase(redacted)")
}
func (phoneResetRequestPhase) LogValue() slog.Value {
	return slog.StringValue("passwordpostgres.phoneResetRequestPhase(redacted)")
}
func (phoneResetRequestPhase) MarshalJSON() ([]byte, error) {
	return nil, password.ErrSensitiveSerialization
}
func (phoneResetRequestPhase) MarshalText() ([]byte, error) {
	return nil, password.ErrSensitiveSerialization
}

func (phoneResetRequestService) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "passwordpostgres.phoneResetRequestService(redacted)")
}
func (phoneResetRequestService) LogValue() slog.Value {
	return slog.StringValue("passwordpostgres.phoneResetRequestService(redacted)")
}
func (phoneResetRequestService) MarshalJSON() ([]byte, error) {
	return nil, password.ErrSensitiveSerialization
}
func (phoneResetRequestService) MarshalText() ([]byte, error) {
	return nil, password.ErrSensitiveSerialization
}

func (phoneResetSuppressedPhase) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "passwordpostgres.phoneResetSuppressedPhase(redacted)")
}
func (phoneResetSuppressedPhase) LogValue() slog.Value {
	return slog.StringValue("passwordpostgres.phoneResetSuppressedPhase(redacted)")
}
func (phoneResetSuppressedPhase) MarshalJSON() ([]byte, error) {
	return nil, password.ErrSensitiveSerialization
}
func (phoneResetSuppressedPhase) MarshalText() ([]byte, error) {
	return nil, password.ErrSensitiveSerialization
}

func (resetCompletionPhase) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "passwordpostgres.resetCompletionPhase(redacted)")
}
func (resetCompletionPhase) LogValue() slog.Value {
	return slog.StringValue("passwordpostgres.resetCompletionPhase(redacted)")
}
func (resetCompletionPhase) MarshalJSON() ([]byte, error) {
	return nil, password.ErrSensitiveSerialization
}
func (resetCompletionPhase) MarshalText() ([]byte, error) {
	return nil, password.ErrSensitiveSerialization
}

func (resetRequestPhase) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "passwordpostgres.resetRequestPhase(redacted)")
}
func (resetRequestPhase) LogValue() slog.Value {
	return slog.StringValue("passwordpostgres.resetRequestPhase(redacted)")
}
func (resetRequestPhase) MarshalJSON() ([]byte, error) {
	return nil, password.ErrSensitiveSerialization
}
func (resetRequestPhase) MarshalText() ([]byte, error) {
	return nil, password.ErrSensitiveSerialization
}

func (resetRequestRuntime) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "passwordpostgres.resetRequestRuntime(redacted)")
}
func (resetRequestRuntime) LogValue() slog.Value {
	return slog.StringValue("passwordpostgres.resetRequestRuntime(redacted)")
}
func (resetRequestRuntime) MarshalJSON() ([]byte, error) {
	return nil, password.ErrSensitiveSerialization
}
func (resetRequestRuntime) MarshalText() ([]byte, error) {
	return nil, password.ErrSensitiveSerialization
}

func (signinMFAChallengePhase) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "passwordpostgres.signinMFAChallengePhase(redacted)")
}
func (signinMFAChallengePhase) LogValue() slog.Value {
	return slog.StringValue("passwordpostgres.signinMFAChallengePhase(redacted)")
}
func (signinMFAChallengePhase) MarshalJSON() ([]byte, error) {
	return nil, password.ErrSensitiveSerialization
}
func (signinMFAChallengePhase) MarshalText() ([]byte, error) {
	return nil, password.ErrSensitiveSerialization
}

func (signinMFAComposition) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "passwordpostgres.signinMFAComposition(redacted)")
}
func (signinMFAComposition) LogValue() slog.Value {
	return slog.StringValue("passwordpostgres.signinMFAComposition(redacted)")
}
func (signinMFAComposition) MarshalJSON() ([]byte, error) {
	return nil, password.ErrSensitiveSerialization
}
func (signinMFAComposition) MarshalText() ([]byte, error) {
	return nil, password.ErrSensitiveSerialization
}

func (signinPhase) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "passwordpostgres.signinPhase(redacted)")
}
func (signinPhase) LogValue() slog.Value {
	return slog.StringValue("passwordpostgres.signinPhase(redacted)")
}
func (signinPhase) MarshalJSON() ([]byte, error) { return nil, password.ErrSensitiveSerialization }
func (signinPhase) MarshalText() ([]byte, error) { return nil, password.ErrSensitiveSerialization }

func (signupExecution) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "passwordpostgres.signupExecution(redacted)")
}
func (signupExecution) LogValue() slog.Value {
	return slog.StringValue("passwordpostgres.signupExecution(redacted)")
}
func (signupExecution) MarshalJSON() ([]byte, error) { return nil, password.ErrSensitiveSerialization }
func (signupExecution) MarshalText() ([]byte, error) { return nil, password.ErrSensitiveSerialization }

func (signupExecutionPreparation) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "passwordpostgres.signupExecutionPreparation(redacted)")
}
func (signupExecutionPreparation) LogValue() slog.Value {
	return slog.StringValue("passwordpostgres.signupExecutionPreparation(redacted)")
}
func (signupExecutionPreparation) MarshalJSON() ([]byte, error) {
	return nil, password.ErrSensitiveSerialization
}
func (signupExecutionPreparation) MarshalText() ([]byte, error) {
	return nil, password.ErrSensitiveSerialization
}

func (signupGenerationPreparation) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "passwordpostgres.signupGenerationPreparation(redacted)")
}
func (signupGenerationPreparation) LogValue() slog.Value {
	return slog.StringValue("passwordpostgres.signupGenerationPreparation(redacted)")
}
func (signupGenerationPreparation) MarshalJSON() ([]byte, error) {
	return nil, password.ErrSensitiveSerialization
}
func (signupGenerationPreparation) MarshalText() ([]byte, error) {
	return nil, password.ErrSensitiveSerialization
}

func (signupPhase) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "passwordpostgres.signupPhase(redacted)")
}
func (signupPhase) LogValue() slog.Value {
	return slog.StringValue("passwordpostgres.signupPhase(redacted)")
}
func (signupPhase) MarshalJSON() ([]byte, error) { return nil, password.ErrSensitiveSerialization }
func (signupPhase) MarshalText() ([]byte, error) { return nil, password.ErrSensitiveSerialization }

func (emailCurrentAddressProfile) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "passwordpostgres.emailCurrentAddressProfile(redacted)")
}
func (emailCurrentAddressProfile) LogValue() slog.Value {
	return slog.StringValue("passwordpostgres.emailCurrentAddressProfile(redacted)")
}
func (emailCurrentAddressProfile) MarshalJSON() ([]byte, error) {
	return nil, password.ErrSensitiveSerialization
}
func (emailCurrentAddressProfile) MarshalText() ([]byte, error) {
	return nil, password.ErrSensitiveSerialization
}

func (phonePasswordRecoverySource) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "passwordpostgres.phonePasswordRecoverySource(redacted)")
}
func (phonePasswordRecoverySource) LogValue() slog.Value {
	return slog.StringValue("passwordpostgres.phonePasswordRecoverySource(redacted)")
}
func (phonePasswordRecoverySource) MarshalJSON() ([]byte, error) {
	return nil, password.ErrSensitiveSerialization
}
func (phonePasswordRecoverySource) MarshalText() ([]byte, error) {
	return nil, password.ErrSensitiveSerialization
}

func (resetRequestDeliveryPreparation) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "passwordpostgres.resetRequestDeliveryPreparation(redacted)")
}
func (resetRequestDeliveryPreparation) LogValue() slog.Value {
	return slog.StringValue("passwordpostgres.resetRequestDeliveryPreparation(redacted)")
}
func (resetRequestDeliveryPreparation) MarshalJSON() ([]byte, error) {
	return nil, password.ErrSensitiveSerialization
}
func (resetRequestDeliveryPreparation) MarshalText() ([]byte, error) {
	return nil, password.ErrSensitiveSerialization
}

func (signupDeliveryPreparation) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "passwordpostgres.signupDeliveryPreparation(redacted)")
}
func (signupDeliveryPreparation) LogValue() slog.Value {
	return slog.StringValue("passwordpostgres.signupDeliveryPreparation(redacted)")
}
func (signupDeliveryPreparation) MarshalJSON() ([]byte, error) {
	return nil, password.ErrSensitiveSerialization
}
func (signupDeliveryPreparation) MarshalText() ([]byte, error) {
	return nil, password.ErrSensitiveSerialization
}
