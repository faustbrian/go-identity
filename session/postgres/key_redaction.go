package postgres

import (
	"fmt"
	"github.com/faustbrian/go-identity/session"
	"log/slog"
)

// The types below hold key material and redact Format. Each also logs
// only that redacted form, and refuses JSON and text where it did not
// already, so no output writes its keys.

func (x AccountSetExecutor) LogValue() slog.Value                  { return slog.StringValue(fmt.Sprint(x)) }
func (AccountSetExecutor) MarshalJSON() ([]byte, error)            { return nil, session.ErrSecretSerialization }
func (x AccountSetExecutor) MarshalText() ([]byte, error)          { return x.MarshalJSON() }
func (x AdminMFARecoveryIssueConfig) MarshalText() ([]byte, error) { return x.MarshalJSON() }
func (x AdminRevokeExecutor) LogValue() slog.Value                 { return slog.StringValue(fmt.Sprint(x)) }
func (x AdminRevokeExecutor) MarshalText() ([]byte, error)         { return x.MarshalJSON() }
func (x AuditLegalHoldAdministratorConfig) LogValue() slog.Value {
	return slog.StringValue(fmt.Sprint(x))
}
func (x AuditLegalHoldAdministratorConfig) MarshalText() ([]byte, error) { return x.MarshalJSON() }
func (x BearerAuthorizer) LogValue() slog.Value                          { return slog.StringValue(fmt.Sprint(x)) }
func (BearerAuthorizer) MarshalJSON() ([]byte, error)                    { return nil, session.ErrSecretSerialization }
func (x BearerAuthorizer) MarshalText() ([]byte, error)                  { return x.MarshalJSON() }
func (x BearerAuthorizerConfig) LogValue() slog.Value                    { return slog.StringValue(fmt.Sprint(x)) }
func (x BearerAuthorizerConfig) MarshalText() ([]byte, error)            { return x.MarshalJSON() }
func (x CookieRevokeOneExecutor) LogValue() slog.Value                   { return slog.StringValue(fmt.Sprint(x)) }
func (x CookieRevokeSetExecutor) LogValue() slog.Value                   { return slog.StringValue(fmt.Sprint(x)) }
func (x LastLoginMethodPreferenceExecutor) LogValue() slog.Value {
	return slog.StringValue(fmt.Sprint(x))
}
func (x LastLoginMethodPreferenceExecutor) MarshalText() ([]byte, error) { return x.MarshalJSON() }
func (x OAuthAccountSelectionContext) LogValue() slog.Value              { return slog.StringValue(fmt.Sprint(x)) }
func (x PrivacyDownloadIssuerConfig) LogValue() slog.Value               { return slog.StringValue(fmt.Sprint(x)) }
func (x PrivacyDownloadIssuerConfig) MarshalText() ([]byte, error)       { return x.MarshalJSON() }
func (x ProfileUpdateService) LogValue() slog.Value                      { return slog.StringValue(fmt.Sprint(x)) }
func (x TransferGenerator) LogValue() slog.Value                         { return slog.StringValue(fmt.Sprint(x)) }
func (TransferGenerator) MarshalJSON() ([]byte, error)                   { return nil, session.ErrSecretSerialization }
func (x TransferGenerator) MarshalText() ([]byte, error)                 { return x.MarshalJSON() }
func (x TransferGeneratorConfig) LogValue() slog.Value                   { return slog.StringValue(fmt.Sprint(x)) }
func (x TransferGeneratorConfig) MarshalText() ([]byte, error)           { return x.MarshalJSON() }

// Services and states below now redact by value as well as by pointer.
func (x AdminMFAResetApprovalCapture) LogValue() slog.Value         { return slog.StringValue(fmt.Sprint(x)) }
func (x AdminMFAResetApprovalCapture) MarshalText() ([]byte, error) { return x.MarshalJSON() }
func (x AuditLegalHoldAdministrator) LogValue() slog.Value          { return slog.StringValue(fmt.Sprint(x)) }
func (AuditLegalHoldAdministrator) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (x AuditLegalHoldAdministrator) MarshalText() ([]byte, error) { return x.MarshalJSON() }
func (x AuditRetentionPolicyAdministrator) LogValue() slog.Value {
	return slog.StringValue(fmt.Sprint(x))
}
func (AuditRetentionPolicyAdministrator) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (x AuditRetentionPolicyAdministrator) MarshalText() ([]byte, error) { return x.MarshalJSON() }
func (x PrivacyArchiveHoldAdministrator) LogValue() slog.Value {
	return slog.StringValue(fmt.Sprint(x))
}
func (PrivacyArchiveHoldAdministrator) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (x PrivacyArchiveHoldAdministrator) MarshalText() ([]byte, error) { return x.MarshalJSON() }
func (x PrivacyExportCanceller) LogValue() slog.Value                  { return slog.StringValue(fmt.Sprint(x)) }
func (PrivacyExportCanceller) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (x PrivacyExportCanceller) MarshalText() ([]byte, error) { return x.MarshalJSON() }
func (x passwordActiveTOTPPrimary) LogValue() slog.Value      { return slog.StringValue(fmt.Sprint(x)) }
