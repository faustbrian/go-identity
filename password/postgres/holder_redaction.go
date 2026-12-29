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

func (SecurityKeyActivationPrimaryRequest) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "passwordpostgres.SecurityKeyActivationPrimaryRequest(redacted)")
}
func (SecurityKeyActivationPrimaryRequest) LogValue() slog.Value {
	return slog.StringValue("passwordpostgres.SecurityKeyActivationPrimaryRequest(redacted)")
}
func (SecurityKeyActivationPrimaryRequest) MarshalJSON() ([]byte, error) {
	return nil, password.ErrSensitiveSerialization
}
func (SecurityKeyActivationPrimaryRequest) MarshalText() ([]byte, error) {
	return nil, password.ErrSensitiveSerialization
}
func (emailPrimaryCustody) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "passwordpostgres.emailPrimaryCustody(redacted)")
}
func (emailPrimaryCustody) LogValue() slog.Value {
	return slog.StringValue("passwordpostgres.emailPrimaryCustody(redacted)")
}
func (emailPrimaryCustody) MarshalJSON() ([]byte, error) {
	return nil, password.ErrSensitiveSerialization
}
func (emailPrimaryCustody) MarshalText() ([]byte, error) {
	return nil, password.ErrSensitiveSerialization
}
func (emailRemovalPhase) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "passwordpostgres.emailRemovalPhase(redacted)")
}
func (emailRemovalPhase) LogValue() slog.Value {
	return slog.StringValue("passwordpostgres.emailRemovalPhase(redacted)")
}
func (emailRemovalPhase) MarshalJSON() ([]byte, error) {
	return nil, password.ErrSensitiveSerialization
}
func (emailRemovalPhase) MarshalText() ([]byte, error) {
	return nil, password.ErrSensitiveSerialization
}
func (keyedEmailInvocation) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "passwordpostgres.keyedEmailInvocation(redacted)")
}
func (keyedEmailInvocation) LogValue() slog.Value {
	return slog.StringValue("passwordpostgres.keyedEmailInvocation(redacted)")
}
func (keyedEmailInvocation) MarshalJSON() ([]byte, error) {
	return nil, password.ErrSensitiveSerialization
}
func (keyedEmailInvocation) MarshalText() ([]byte, error) {
	return nil, password.ErrSensitiveSerialization
}
func (mfaEnablePrimaryCustody) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "passwordpostgres.mfaEnablePrimaryCustody(redacted)")
}
func (mfaEnablePrimaryCustody) LogValue() slog.Value {
	return slog.StringValue("passwordpostgres.mfaEnablePrimaryCustody(redacted)")
}
func (mfaEnablePrimaryCustody) MarshalJSON() ([]byte, error) {
	return nil, password.ErrSensitiveSerialization
}
func (mfaEnablePrimaryCustody) MarshalText() ([]byte, error) {
	return nil, password.ErrSensitiveSerialization
}
func (passwordSecurityKeyContinuationInput) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "passwordpostgres.passwordSecurityKeyContinuationInput(redacted)")
}
func (passwordSecurityKeyContinuationInput) LogValue() slog.Value {
	return slog.StringValue("passwordpostgres.passwordSecurityKeyContinuationInput(redacted)")
}
func (passwordSecurityKeyContinuationInput) MarshalJSON() ([]byte, error) {
	return nil, password.ErrSensitiveSerialization
}
func (passwordSecurityKeyContinuationInput) MarshalText() ([]byte, error) {
	return nil, password.ErrSensitiveSerialization
}
func (phoneChangeSendPhase) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "passwordpostgres.phoneChangeSendPhase(redacted)")
}
func (phoneChangeSendPhase) LogValue() slog.Value {
	return slog.StringValue("passwordpostgres.phoneChangeSendPhase(redacted)")
}
func (phoneChangeSendPhase) MarshalJSON() ([]byte, error) {
	return nil, password.ErrSensitiveSerialization
}
func (phoneChangeSendPhase) MarshalText() ([]byte, error) {
	return nil, password.ErrSensitiveSerialization
}
func (phoneChangeUpdatePhase) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "passwordpostgres.phoneChangeUpdatePhase(redacted)")
}
func (phoneChangeUpdatePhase) LogValue() slog.Value {
	return slog.StringValue("passwordpostgres.phoneChangeUpdatePhase(redacted)")
}
func (phoneChangeUpdatePhase) MarshalJSON() ([]byte, error) {
	return nil, password.ErrSensitiveSerialization
}
func (phoneChangeUpdatePhase) MarshalText() ([]byte, error) {
	return nil, password.ErrSensitiveSerialization
}
func (phoneEnrollmentOutput) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "passwordpostgres.phoneEnrollmentOutput(redacted)")
}
func (phoneEnrollmentOutput) LogValue() slog.Value {
	return slog.StringValue("passwordpostgres.phoneEnrollmentOutput(redacted)")
}
func (phoneEnrollmentOutput) MarshalJSON() ([]byte, error) {
	return nil, password.ErrSensitiveSerialization
}
func (phoneEnrollmentOutput) MarshalText() ([]byte, error) {
	return nil, password.ErrSensitiveSerialization
}
func (phoneEnrollmentPhase) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "passwordpostgres.phoneEnrollmentPhase(redacted)")
}
func (phoneEnrollmentPhase) LogValue() slog.Value {
	return slog.StringValue("passwordpostgres.phoneEnrollmentPhase(redacted)")
}
func (phoneEnrollmentPhase) MarshalJSON() ([]byte, error) {
	return nil, password.ErrSensitiveSerialization
}
func (phoneEnrollmentPhase) MarshalText() ([]byte, error) {
	return nil, password.ErrSensitiveSerialization
}
func (phoneRemovalPhase) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "passwordpostgres.phoneRemovalPhase(redacted)")
}
func (phoneRemovalPhase) LogValue() slog.Value {
	return slog.StringValue("passwordpostgres.phoneRemovalPhase(redacted)")
}
func (phoneRemovalPhase) MarshalJSON() ([]byte, error) {
	return nil, password.ErrSensitiveSerialization
}
func (phoneRemovalPhase) MarshalText() ([]byte, error) {
	return nil, password.ErrSensitiveSerialization
}
func (resetSendKey) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "passwordpostgres.resetSendKey(redacted)")
}
func (resetSendKey) LogValue() slog.Value {
	return slog.StringValue("passwordpostgres.resetSendKey(redacted)")
}
func (resetSendKey) MarshalJSON() ([]byte, error) {
	return nil, password.ErrSensitiveSerialization
}
func (resetSendKey) MarshalText() ([]byte, error) {
	return nil, password.ErrSensitiveSerialization
}
func (securityKeyCompletionPhase) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "passwordpostgres.securityKeyCompletionPhase(redacted)")
}
func (securityKeyCompletionPhase) LogValue() slog.Value {
	return slog.StringValue("passwordpostgres.securityKeyCompletionPhase(redacted)")
}
func (securityKeyCompletionPhase) MarshalJSON() ([]byte, error) {
	return nil, password.ErrSensitiveSerialization
}
func (securityKeyCompletionPhase) MarshalText() ([]byte, error) {
	return nil, password.ErrSensitiveSerialization
}
func (usernameRenamePhase) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "passwordpostgres.usernameRenamePhase(redacted)")
}
func (usernameRenamePhase) LogValue() slog.Value {
	return slog.StringValue("passwordpostgres.usernameRenamePhase(redacted)")
}
func (usernameRenamePhase) MarshalJSON() ([]byte, error) {
	return nil, password.ErrSensitiveSerialization
}
func (usernameRenamePhase) MarshalText() ([]byte, error) {
	return nil, password.ErrSensitiveSerialization
}
func (verificationMFAChallengePhase) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "passwordpostgres.verificationMFAChallengePhase(redacted)")
}
func (verificationMFAChallengePhase) LogValue() slog.Value {
	return slog.StringValue("passwordpostgres.verificationMFAChallengePhase(redacted)")
}
func (verificationMFAChallengePhase) MarshalJSON() ([]byte, error) {
	return nil, password.ErrSensitiveSerialization
}
func (verificationMFAChallengePhase) MarshalText() ([]byte, error) {
	return nil, password.ErrSensitiveSerialization
}
func (verificationMFAInput) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "passwordpostgres.verificationMFAInput(redacted)")
}
func (verificationMFAInput) LogValue() slog.Value {
	return slog.StringValue("passwordpostgres.verificationMFAInput(redacted)")
}
func (verificationMFAInput) MarshalJSON() ([]byte, error) {
	return nil, password.ErrSensitiveSerialization
}
func (verificationMFAInput) MarshalText() ([]byte, error) {
	return nil, password.ErrSensitiveSerialization
}
func (*verificationSigninPhase) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "passwordpostgres.verificationSigninPhase(redacted)")
}
func (*verificationSigninPhase) LogValue() slog.Value {
	return slog.StringValue("passwordpostgres.verificationSigninPhase(redacted)")
}
func (*verificationSigninPhase) MarshalJSON() ([]byte, error) {
	return nil, password.ErrSensitiveSerialization
}
func (*verificationSigninPhase) MarshalText() ([]byte, error) {
	return nil, password.ErrSensitiveSerialization
}
