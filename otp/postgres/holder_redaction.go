package postgres

import (
	"fmt"
	"io"
	"log/slog"

	"github.com/faustbrian/go-identity/otp"
)

// The types below hold key material, or a value that redacts it, in an
// unexported field. fmt prints an unexported field raw without calling its
// Format, so each holder redacts itself and refuses JSON and text.

func (AnonymizedOTPCompletion) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "postgres.AnonymizedOTPCompletion(redacted)")
}
func (AnonymizedOTPCompletion) LogValue() slog.Value {
	return slog.StringValue("postgres.AnonymizedOTPCompletion(redacted)")
}
func (AnonymizedOTPCompletion) MarshalJSON() ([]byte, error) {
	return nil, otp.ErrSensitiveSerialization
}
func (AnonymizedOTPCompletion) MarshalText() ([]byte, error) {
	return nil, otp.ErrSensitiveSerialization
}

func (phoneSignupVerifyService) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "postgres.phoneSignupVerifyService(redacted)")
}
func (phoneSignupVerifyService) LogValue() slog.Value {
	return slog.StringValue("postgres.phoneSignupVerifyService(redacted)")
}
func (phoneSignupVerifyService) MarshalJSON() ([]byte, error) {
	return nil, otp.ErrSensitiveSerialization
}
func (phoneSignupVerifyService) MarshalText() ([]byte, error) {
	return nil, otp.ErrSensitiveSerialization
}

func (sendCaptchaInvocation) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "postgres.sendCaptchaInvocation(redacted)")
}
func (sendCaptchaInvocation) LogValue() slog.Value {
	return slog.StringValue("postgres.sendCaptchaInvocation(redacted)")
}
func (sendCaptchaInvocation) MarshalJSON() ([]byte, error) { return nil, otp.ErrSensitiveSerialization }
func (sendCaptchaInvocation) MarshalText() ([]byte, error) { return nil, otp.ErrSensitiveSerialization }

func (OTPAnonymizationCompletionConfiguration) LogValue() slog.Value {
	return slog.StringValue("otp.postgres.OTPAnonymizationCompletionConfiguration(redacted)")
}
func (OTPAnonymizationCompletionConfiguration) MarshalJSON() ([]byte, error) {
	return nil, otp.ErrSensitiveSerialization
}
func (OTPAnonymizationCompletionConfiguration) MarshalText() ([]byte, error) {
	return nil, otp.ErrSensitiveSerialization
}

func (phoneSigninProfile) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "postgres.phoneSigninProfile(redacted)")
}
func (phoneSigninProfile) LogValue() slog.Value {
	return slog.StringValue("postgres.phoneSigninProfile(redacted)")
}
func (phoneSigninProfile) MarshalJSON() ([]byte, error) {
	return nil, otp.ErrSensitiveSerialization
}
func (phoneSigninProfile) MarshalText() ([]byte, error) {
	return nil, otp.ErrSensitiveSerialization
}

func (phoneSignupSendProfileState) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "postgres.phoneSignupSendProfileState(redacted)")
}
func (phoneSignupSendProfileState) LogValue() slog.Value {
	return slog.StringValue("postgres.phoneSignupSendProfileState(redacted)")
}
func (phoneSignupSendProfileState) MarshalJSON() ([]byte, error) {
	return nil, otp.ErrSensitiveSerialization
}
func (phoneSignupSendProfileState) MarshalText() ([]byte, error) {
	return nil, otp.ErrSensitiveSerialization
}

func (preparedSendConfig) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "postgres.preparedSendConfig(redacted)")
}
func (preparedSendConfig) LogValue() slog.Value {
	return slog.StringValue("postgres.preparedSendConfig(redacted)")
}
func (preparedSendConfig) MarshalJSON() ([]byte, error) {
	return nil, otp.ErrSensitiveSerialization
}
func (preparedSendConfig) MarshalText() ([]byte, error) {
	return nil, otp.ErrSensitiveSerialization
}

func (sendKey) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "postgres.sendKey(redacted)")
}
func (sendKey) LogValue() slog.Value {
	return slog.StringValue("postgres.sendKey(redacted)")
}
func (sendKey) MarshalJSON() ([]byte, error) {
	return nil, otp.ErrSensitiveSerialization
}
func (sendKey) MarshalText() ([]byte, error) {
	return nil, otp.ErrSensitiveSerialization
}
