package mfapostgres

import (
	"fmt"
	"github.com/faustbrian/go-identity/session"
	"log/slog"
)

// The types below hold key material and redact Format. Each also logs
// only that redacted form, and refuses JSON and text where it did not
// already, so no output writes its keys.

func (x EmailChangeFactorSource) LogValue() slog.Value       { return slog.StringValue(fmt.Sprint(x)) }
func (x OTPActiveStepUpConfig) LogValue() slog.Value         { return slog.StringValue(fmt.Sprint(x)) }
func (x SecurityKeyActivationWrite) LogValue() slog.Value    { return slog.StringValue(fmt.Sprint(x)) }
func (x SecurityKeyActiveStepUpConfig) LogValue() slog.Value { return slog.StringValue(fmt.Sprint(x)) }
func (x TOTPActiveStepUpConfig) LogValue() slog.Value        { return slog.StringValue(fmt.Sprint(x)) }
func (x TOTPConfirmationConfig) LogValue() slog.Value        { return slog.StringValue(fmt.Sprint(x)) }
func (x TOTPEnrollmentPreparer) LogValue() slog.Value        { return slog.StringValue(fmt.Sprint(x)) }
func (x adminMFAResetFactorEffect) LogValue() slog.Value     { return slog.StringValue(fmt.Sprint(x)) }
func (adminMFAResetFactorEffect) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (x adminMFAResetFactorEffect) MarshalText() ([]byte, error) { return x.MarshalJSON() }
