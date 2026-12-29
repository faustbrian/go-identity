package mfapostgres

import (
	"fmt"
	"io"
	"log/slog"

	"github.com/faustbrian/go-identity/session"
)

// The types below hold key material, or a value that redacts it, in an
// unexported field. fmt prints an unexported field raw without calling its
// Format, so each holder redacts itself and refuses JSON and text.

func (UserAnonymizeMFACompletion) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "mfapostgres.UserAnonymizeMFACompletion(redacted)")
}
func (UserAnonymizeMFACompletion) LogValue() slog.Value {
	return slog.StringValue("mfapostgres.UserAnonymizeMFACompletion(redacted)")
}
func (UserAnonymizeMFACompletion) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (UserAnonymizeMFACompletion) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

func (activeStepUpState) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "mfapostgres.activeStepUpState(redacted)")
}
func (activeStepUpState) LogValue() slog.Value {
	return slog.StringValue("mfapostgres.activeStepUpState(redacted)")
}
func (activeStepUpState) MarshalJSON() ([]byte, error) { return nil, session.ErrSecretSerialization }
func (activeStepUpState) MarshalText() ([]byte, error) { return nil, session.ErrSecretSerialization }

func (*securityKeyAssertionState) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "mfapostgres.securityKeyAssertionState(redacted)")
}
func (*securityKeyAssertionState) LogValue() slog.Value {
	return slog.StringValue("mfapostgres.securityKeyAssertionState(redacted)")
}
func (*securityKeyAssertionState) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (*securityKeyAssertionState) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

func (*securityKeyEnrollmentState) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "mfapostgres.securityKeyEnrollmentState(redacted)")
}
func (*securityKeyEnrollmentState) LogValue() slog.Value {
	return slog.StringValue("mfapostgres.securityKeyEnrollmentState(redacted)")
}
func (*securityKeyEnrollmentState) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (*securityKeyEnrollmentState) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

func (*securityKeyStepUpState) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "mfapostgres.securityKeyStepUpState(redacted)")
}
func (*securityKeyStepUpState) LogValue() slog.Value {
	return slog.StringValue("mfapostgres.securityKeyStepUpState(redacted)")
}
func (*securityKeyStepUpState) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (*securityKeyStepUpState) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

func (totpEnrollmentState) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "mfapostgres.totpEnrollmentState(redacted)")
}
func (totpEnrollmentState) LogValue() slog.Value {
	return slog.StringValue("mfapostgres.totpEnrollmentState(redacted)")
}
func (totpEnrollmentState) MarshalJSON() ([]byte, error) { return nil, session.ErrSecretSerialization }
func (totpEnrollmentState) MarshalText() ([]byte, error) { return nil, session.ErrSecretSerialization }

func (SecurityKeyAssertionConfig) LogValue() slog.Value {
	return slog.StringValue("mfapostgres.SecurityKeyAssertionConfig(redacted)")
}
func (SecurityKeyAssertionConfig) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (SecurityKeyAssertionConfig) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

func (adminMFARecoveryIssueDeliveryPreparation) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "mfapostgres.adminMFARecoveryIssueDeliveryPreparation(redacted)")
}
func (adminMFARecoveryIssueDeliveryPreparation) LogValue() slog.Value {
	return slog.StringValue("mfapostgres.adminMFARecoveryIssueDeliveryPreparation(redacted)")
}
func (adminMFARecoveryIssueDeliveryPreparation) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (adminMFARecoveryIssueDeliveryPreparation) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

func (activeStepUpPhase) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "mfapostgres.activeStepUpPhase(redacted)")
}
func (activeStepUpPhase) LogValue() slog.Value {
	return slog.StringValue("mfapostgres.activeStepUpPhase(redacted)")
}
func (activeStepUpPhase) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (activeStepUpPhase) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (factorUpdateOutput) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "mfapostgres.factorUpdateOutput(redacted)")
}
func (factorUpdateOutput) LogValue() slog.Value {
	return slog.StringValue("mfapostgres.factorUpdateOutput(redacted)")
}
func (factorUpdateOutput) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (factorUpdateOutput) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (factorUpdatePhase) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "mfapostgres.factorUpdatePhase(redacted)")
}
func (factorUpdatePhase) LogValue() slog.Value {
	return slog.StringValue("mfapostgres.factorUpdatePhase(redacted)")
}
func (factorUpdatePhase) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (factorUpdatePhase) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (otpActivePhase) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "mfapostgres.otpActivePhase(redacted)")
}
func (otpActivePhase) LogValue() slog.Value {
	return slog.StringValue("mfapostgres.otpActivePhase(redacted)")
}
func (otpActivePhase) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (otpActivePhase) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (otpActiveState) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "mfapostgres.otpActiveState(redacted)")
}
func (otpActiveState) LogValue() slog.Value {
	return slog.StringValue("mfapostgres.otpActiveState(redacted)")
}
func (otpActiveState) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (otpActiveState) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (recoveryRegenerationOutput) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "mfapostgres.recoveryRegenerationOutput(redacted)")
}
func (recoveryRegenerationOutput) LogValue() slog.Value {
	return slog.StringValue("mfapostgres.recoveryRegenerationOutput(redacted)")
}
func (recoveryRegenerationOutput) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (recoveryRegenerationOutput) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (recoveryRegenerationPhase) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "mfapostgres.recoveryRegenerationPhase(redacted)")
}
func (recoveryRegenerationPhase) LogValue() slog.Value {
	return slog.StringValue("mfapostgres.recoveryRegenerationPhase(redacted)")
}
func (recoveryRegenerationPhase) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (recoveryRegenerationPhase) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (securityKeyActivationPhase) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "mfapostgres.securityKeyActivationPhase(redacted)")
}
func (securityKeyActivationPhase) LogValue() slog.Value {
	return slog.StringValue("mfapostgres.securityKeyActivationPhase(redacted)")
}
func (securityKeyActivationPhase) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (securityKeyActivationPhase) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (securityKeyAssertionPhase) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "mfapostgres.securityKeyAssertionPhase(redacted)")
}
func (securityKeyAssertionPhase) LogValue() slog.Value {
	return slog.StringValue("mfapostgres.securityKeyAssertionPhase(redacted)")
}
func (securityKeyAssertionPhase) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (securityKeyAssertionPhase) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (securityKeyOptionsPhase) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "mfapostgres.securityKeyOptionsPhase(redacted)")
}
func (securityKeyOptionsPhase) LogValue() slog.Value {
	return slog.StringValue("mfapostgres.securityKeyOptionsPhase(redacted)")
}
func (securityKeyOptionsPhase) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (securityKeyOptionsPhase) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (totpEnrollmentOutput) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "mfapostgres.totpEnrollmentOutput(redacted)")
}
func (totpEnrollmentOutput) LogValue() slog.Value {
	return slog.StringValue("mfapostgres.totpEnrollmentOutput(redacted)")
}
func (totpEnrollmentOutput) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (totpEnrollmentOutput) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (totpEnrollmentRestored) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "mfapostgres.totpEnrollmentRestored(redacted)")
}
func (totpEnrollmentRestored) LogValue() slog.Value {
	return slog.StringValue("mfapostgres.totpEnrollmentRestored(redacted)")
}
func (totpEnrollmentRestored) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (totpEnrollmentRestored) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (totpURIOutput) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "mfapostgres.totpURIOutput(redacted)")
}
func (totpURIOutput) LogValue() slog.Value {
	return slog.StringValue("mfapostgres.totpURIOutput(redacted)")
}
func (totpURIOutput) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (totpURIOutput) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (totpURIPhase) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "mfapostgres.totpURIPhase(redacted)")
}
func (totpURIPhase) LogValue() slog.Value {
	return slog.StringValue("mfapostgres.totpURIPhase(redacted)")
}
func (totpURIPhase) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (totpURIPhase) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (trustedDeviceRevokePhase) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "mfapostgres.trustedDeviceRevokePhase(redacted)")
}
func (trustedDeviceRevokePhase) LogValue() slog.Value {
	return slog.StringValue("mfapostgres.trustedDeviceRevokePhase(redacted)")
}
func (trustedDeviceRevokePhase) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (trustedDeviceRevokePhase) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

func (SecurityKeyStepUpProofEraser) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "mfapostgres.SecurityKeyStepUpProofEraser(redacted)")
}
func (SecurityKeyStepUpProofEraser) LogValue() slog.Value {
	return slog.StringValue("mfapostgres.SecurityKeyStepUpProofEraser(redacted)")
}
func (SecurityKeyStepUpProofEraser) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (SecurityKeyStepUpProofEraser) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
