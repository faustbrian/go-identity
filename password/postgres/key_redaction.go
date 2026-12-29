package passwordpostgres

import (
	"fmt"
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
