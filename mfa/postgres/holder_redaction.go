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
