package identity

import (
	"fmt"
	"io"
	"log/slog"
)

// The types below hold key material, or a value that redacts it, in an
// unexported field. fmt prints an unexported field raw without calling its
// Format, so each holder redacts itself and refuses JSON and text.

func (UserListConfig) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identity.UserListConfig(redacted)")
}
func (UserListConfig) LogValue() slog.Value {
	return slog.StringValue("identity.UserListConfig(redacted)")
}
func (UserListConfig) MarshalJSON() ([]byte, error) {
	return nil, InvalidInputError{Field: "sensitive_serialization"}
}
func (UserListConfig) MarshalText() ([]byte, error) {
	return nil, InvalidInputError{Field: "sensitive_serialization"}
}

func (UserQueryService) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identity.UserQueryService(redacted)")
}
func (UserQueryService) LogValue() slog.Value {
	return slog.StringValue("identity.UserQueryService(redacted)")
}
func (UserQueryService) MarshalJSON() ([]byte, error) {
	return nil, InvalidInputError{Field: "sensitive_serialization"}
}
func (UserQueryService) MarshalText() ([]byte, error) {
	return nil, InvalidInputError{Field: "sensitive_serialization"}
}

func (oauthFirstPasswordCommandState) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identity.oauthFirstPasswordCommandState(redacted)")
}
func (oauthFirstPasswordCommandState) LogValue() slog.Value {
	return slog.StringValue("identity.oauthFirstPasswordCommandState(redacted)")
}
func (oauthFirstPasswordCommandState) MarshalJSON() ([]byte, error) {
	return nil, InvalidInputError{Field: "sensitive_serialization"}
}
func (oauthFirstPasswordCommandState) MarshalText() ([]byte, error) {
	return nil, InvalidInputError{Field: "sensitive_serialization"}
}

func (otpPasswordResetGeneratedState) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identity.otpPasswordResetGeneratedState(redacted)")
}
func (otpPasswordResetGeneratedState) LogValue() slog.Value {
	return slog.StringValue("identity.otpPasswordResetGeneratedState(redacted)")
}
func (otpPasswordResetGeneratedState) MarshalJSON() ([]byte, error) {
	return nil, InvalidInputError{Field: "sensitive_serialization"}
}
func (otpPasswordResetGeneratedState) MarshalText() ([]byte, error) {
	return nil, InvalidInputError{Field: "sensitive_serialization"}
}

func (passwordFirstSetCommandState) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identity.passwordFirstSetCommandState(redacted)")
}
func (passwordFirstSetCommandState) LogValue() slog.Value {
	return slog.StringValue("identity.passwordFirstSetCommandState(redacted)")
}
func (passwordFirstSetCommandState) MarshalJSON() ([]byte, error) {
	return nil, InvalidInputError{Field: "sensitive_serialization"}
}
func (passwordFirstSetCommandState) MarshalText() ([]byte, error) {
	return nil, InvalidInputError{Field: "sensitive_serialization"}
}

func (*oauthCallbackOwner) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identity.oauthCallbackOwner(redacted)")
}
func (*oauthCallbackOwner) LogValue() slog.Value {
	return slog.StringValue("identity.oauthCallbackOwner(redacted)")
}
func (*oauthCallbackOwner) MarshalJSON() ([]byte, error) {
	return nil, InvalidInputError{Field: "sensitive_serialization"}
}
func (*oauthCallbackOwner) MarshalText() ([]byte, error) {
	return nil, InvalidInputError{Field: "sensitive_serialization"}
}
func (oauthReauthenticationCommandState) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identity.oauthReauthenticationCommandState(redacted)")
}
func (oauthReauthenticationCommandState) LogValue() slog.Value {
	return slog.StringValue("identity.oauthReauthenticationCommandState(redacted)")
}
func (oauthReauthenticationCommandState) MarshalJSON() ([]byte, error) {
	return nil, InvalidInputError{Field: "sensitive_serialization"}
}
func (oauthReauthenticationCommandState) MarshalText() ([]byte, error) {
	return nil, InvalidInputError{Field: "sensitive_serialization"}
}
func (otpPasswordResetInputState) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identity.otpPasswordResetInputState(redacted)")
}
func (otpPasswordResetInputState) LogValue() slog.Value {
	return slog.StringValue("identity.otpPasswordResetInputState(redacted)")
}
func (otpPasswordResetInputState) MarshalJSON() ([]byte, error) {
	return nil, InvalidInputError{Field: "sensitive_serialization"}
}
func (otpPasswordResetInputState) MarshalText() ([]byte, error) {
	return nil, InvalidInputError{Field: "sensitive_serialization"}
}
func (phonePasswordResetCommandState) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identity.phonePasswordResetCommandState(redacted)")
}
func (phonePasswordResetCommandState) LogValue() slog.Value {
	return slog.StringValue("identity.phonePasswordResetCommandState(redacted)")
}
func (phonePasswordResetCommandState) MarshalJSON() ([]byte, error) {
	return nil, InvalidInputError{Field: "sensitive_serialization"}
}
func (phonePasswordResetCommandState) MarshalText() ([]byte, error) {
	return nil, InvalidInputError{Field: "sensitive_serialization"}
}
func (requiredPasswordChangeCommandState) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identity.requiredPasswordChangeCommandState(redacted)")
}
func (requiredPasswordChangeCommandState) LogValue() slog.Value {
	return slog.StringValue("identity.requiredPasswordChangeCommandState(redacted)")
}
func (requiredPasswordChangeCommandState) MarshalJSON() ([]byte, error) {
	return nil, InvalidInputError{Field: "sensitive_serialization"}
}
func (requiredPasswordChangeCommandState) MarshalText() ([]byte, error) {
	return nil, InvalidInputError{Field: "sensitive_serialization"}
}
func (samlIDPConfirmationCommandState) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identity.samlIDPConfirmationCommandState(redacted)")
}
func (samlIDPConfirmationCommandState) LogValue() slog.Value {
	return slog.StringValue("identity.samlIDPConfirmationCommandState(redacted)")
}
func (samlIDPConfirmationCommandState) MarshalJSON() ([]byte, error) {
	return nil, InvalidInputError{Field: "sensitive_serialization"}
}
func (samlIDPConfirmationCommandState) MarshalText() ([]byte, error) {
	return nil, InvalidInputError{Field: "sensitive_serialization"}
}
