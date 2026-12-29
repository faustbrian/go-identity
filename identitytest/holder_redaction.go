package identitytest

import (
	"errors"
	"fmt"
	"io"
	"log/slog"
)

// errHolderSerialization refuses to encode a value holding key material.
var errHolderSerialization = errors.New("identitytest: sensitive serialization refused")

// The types below hold key material, or a value that redacts it, in an
// unexported field. fmt prints an unexported field raw without calling its
// Format, so each holder redacts itself and refuses JSON and text.
func (adminUserStatusCustody) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identitytest.adminUserStatusCustody(redacted)")
}
func (adminUserStatusCustody) LogValue() slog.Value {
	return slog.StringValue("identitytest.adminUserStatusCustody(redacted)")
}
func (adminUserStatusCustody) MarshalJSON() ([]byte, error) {
	return nil, errHolderSerialization
}
func (adminUserStatusCustody) MarshalText() ([]byte, error) {
	return nil, errHolderSerialization
}
func (emailOTPChangeConfirmBody) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identitytest.emailOTPChangeConfirmBody(redacted)")
}
func (emailOTPChangeConfirmBody) LogValue() slog.Value {
	return slog.StringValue("identitytest.emailOTPChangeConfirmBody(redacted)")
}
func (emailOTPLoginSigninBody) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identitytest.emailOTPLoginSigninBody(redacted)")
}
func (emailOTPLoginSigninBody) LogValue() slog.Value {
	return slog.StringValue("identitytest.emailOTPLoginSigninBody(redacted)")
}
func (magicLinkLoginConsumeBody) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identitytest.magicLinkLoginConsumeBody(redacted)")
}
func (magicLinkLoginConsumeBody) LogValue() slog.Value {
	return slog.StringValue("identitytest.magicLinkLoginConsumeBody(redacted)")
}
func (passwordChangeBody) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identitytest.passwordChangeBody(redacted)")
}
func (passwordChangeBody) LogValue() slog.Value {
	return slog.StringValue("identitytest.passwordChangeBody(redacted)")
}
func (passwordChangeVerificationBody) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identitytest.passwordChangeVerificationBody(redacted)")
}
func (passwordChangeVerificationBody) LogValue() slog.Value {
	return slog.StringValue("identitytest.passwordChangeVerificationBody(redacted)")
}
func (passwordLoginBody) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identitytest.passwordLoginBody(redacted)")
}
func (passwordLoginBody) LogValue() slog.Value {
	return slog.StringValue("identitytest.passwordLoginBody(redacted)")
}
func (passwordResetCompleteBody) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identitytest.passwordResetCompleteBody(redacted)")
}
func (passwordResetCompleteBody) LogValue() slog.Value {
	return slog.StringValue("identitytest.passwordResetCompleteBody(redacted)")
}
func (phoneOTPLoginSigninBody) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identitytest.phoneOTPLoginSigninBody(redacted)")
}
func (phoneOTPLoginSigninBody) LogValue() slog.Value {
	return slog.StringValue("identitytest.phoneOTPLoginSigninBody(redacted)")
}
func (phonePasswordLoginBody) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identitytest.phonePasswordLoginBody(redacted)")
}
func (phonePasswordLoginBody) LogValue() slog.Value {
	return slog.StringValue("identitytest.phonePasswordLoginBody(redacted)")
}
func (verifiedUserSignupBody) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identitytest.verifiedUserSignupBody(redacted)")
}
func (verifiedUserSignupBody) LogValue() slog.Value {
	return slog.StringValue("identitytest.verifiedUserSignupBody(redacted)")
}
