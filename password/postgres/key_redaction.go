package passwordpostgres

import (
	"fmt"
	password "github.com/faustbrian/go-identity/password"
	"log/slog"
)

// The types below hold key material and redact Format. Each also logs
// only that redacted form, and refuses JSON and text where it did not
// already, so no output writes its keys.

func (x AdminPasswordSetRequest) LogValue() slog.Value       { return slog.StringValue(fmt.Sprint(x)) }
func (x DeletionPrimaryRequest) LogValue() slog.Value        { return slog.StringValue(fmt.Sprint(x)) }
func (x EmailChangeNotificationConfig) LogValue() slog.Value { return slog.StringValue(fmt.Sprint(x)) }
func (x EmailManagementConfig) LogValue() slog.Value         { return slog.StringValue(fmt.Sprint(x)) }
func (x EmailOTPResetConfig) LogValue() slog.Value           { return slog.StringValue(fmt.Sprint(x)) }
func (x EmailPrimaryRequest) LogValue() slog.Value           { return slog.StringValue(fmt.Sprint(x)) }
func (x MFAChallengeConfig) LogValue() slog.Value            { return slog.StringValue(fmt.Sprint(x)) }
func (x MFAEnablePrimaryRequest) LogValue() slog.Value       { return slog.StringValue(fmt.Sprint(x)) }
func (x OAuthFirstPasswordRequest) LogValue() slog.Value     { return slog.StringValue(fmt.Sprint(x)) }
func (x PasswordChangeRequest) LogValue() slog.Value         { return slog.StringValue(fmt.Sprint(x)) }
func (x PasswordChangeRequest) MarshalText() ([]byte, error) { return x.MarshalJSON() }
func (x PhoneChangeConfig) LogValue() slog.Value             { return slog.StringValue(fmt.Sprint(x)) }
func (x PhonePasswordResetRequestConfig) LogValue() slog.Value {
	return slog.StringValue(fmt.Sprint(x))
}
func (x PhoneRemovalConfig) LogValue() slog.Value           { return slog.StringValue(fmt.Sprint(x)) }
func (x PhoneVerificationConfig) LogValue() slog.Value      { return slog.StringValue(fmt.Sprint(x)) }
func (x ReauthenticationConfig) LogValue() slog.Value       { return slog.StringValue(fmt.Sprint(x)) }
func (x ReauthenticationRequest) LogValue() slog.Value      { return slog.StringValue(fmt.Sprint(x)) }
func (x SigninConfig) LogValue() slog.Value                 { return slog.StringValue(fmt.Sprint(x)) }
func (x SignupConfig) LogValue() slog.Value                 { return slog.StringValue(fmt.Sprint(x)) }
func (x SignupDeliveryConfig) LogValue() slog.Value         { return slog.StringValue(fmt.Sprint(x)) }
func (x SignupDeliveryConfig) MarshalText() ([]byte, error) { return x.MarshalJSON() }
func (x UserAnonymizePrimaryRequest) LogValue() slog.Value  { return slog.StringValue(fmt.Sprint(x)) }
func (x UsernameRenameConfig) LogValue() slog.Value         { return slog.StringValue(fmt.Sprint(x)) }
func (x UsernameRenameConfig) MarshalText() ([]byte, error) { return x.MarshalJSON() }
func (x mfaSigninPrimary) LogValue() slog.Value             { return slog.StringValue(fmt.Sprint(x)) }

// Services and states below now redact by value as well as by pointer.
func (x AdminPasswordSetService) LogValue() slog.Value { return slog.StringValue(fmt.Sprint(x)) }
func (x EmailOTPResetService) LogValue() slog.Value    { return slog.StringValue(fmt.Sprint(x)) }
func (x PasswordChangeService) LogValue() slog.Value   { return slog.StringValue(fmt.Sprint(x)) }
func (PasswordChangeService) MarshalJSON() ([]byte, error) {
	return nil, password.ErrSensitiveSerialization
}
func (x PasswordChangeService) MarshalText() ([]byte, error) { return x.MarshalJSON() }
func (x PasswordCompromiseService) LogValue() slog.Value     { return slog.StringValue(fmt.Sprint(x)) }
func (PasswordCompromiseService) MarshalJSON() ([]byte, error) {
	return nil, password.ErrSensitiveSerialization
}
func (x PasswordCompromiseService) MarshalText() ([]byte, error) { return x.MarshalJSON() }
func (x ReauthenticationService) LogValue() slog.Value           { return slog.StringValue(fmt.Sprint(x)) }
func (ReauthenticationService) MarshalJSON() ([]byte, error) {
	return nil, password.ErrSensitiveSerialization
}
func (x ReauthenticationService) MarshalText() ([]byte, error) { return x.MarshalJSON() }
func (x SigninService) LogValue() slog.Value                   { return slog.StringValue(fmt.Sprint(x)) }
func (SigninService) MarshalJSON() ([]byte, error)             { return nil, password.ErrSensitiveSerialization }
func (x SigninService) MarshalText() ([]byte, error)           { return x.MarshalJSON() }
func (x deletionPrimaryAdmission) LogValue() slog.Value        { return slog.StringValue(fmt.Sprint(x)) }
func (deletionPrimaryAdmission) MarshalJSON() ([]byte, error) {
	return nil, password.ErrSensitiveSerialization
}
func (x deletionPrimaryAdmission) MarshalText() ([]byte, error) { return x.MarshalJSON() }
