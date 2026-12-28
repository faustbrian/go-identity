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
