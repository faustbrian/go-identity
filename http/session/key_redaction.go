package sessionhttp

import (
	"fmt"
	"log/slog"
)

// The types below hold key material and redact Format. Each also logs
// only that redacted form, and refuses JSON and text where it did not
// already, so no output writes its keys.

func (x AdminSessionRevokeAllInput) LogValue() slog.Value   { return slog.StringValue(fmt.Sprint(x)) }
func (x AdminSessionRevokeInput) LogValue() slog.Value      { return slog.StringValue(fmt.Sprint(x)) }
func (x AdminUserAnonymizeInput) LogValue() slog.Value      { return slog.StringValue(fmt.Sprint(x)) }
func (x AdminUserCreateInput) LogValue() slog.Value         { return slog.StringValue(fmt.Sprint(x)) }
func (x AdminUserCreateInput) MarshalText() ([]byte, error) { return x.MarshalJSON() }
func (x AdminUserGetInput) LogValue() slog.Value            { return slog.StringValue(fmt.Sprint(x)) }
func (x AdminUserGetInput) MarshalText() ([]byte, error)    { return x.MarshalJSON() }
func (x AdminUserListInput) LogValue() slog.Value           { return slog.StringValue(fmt.Sprint(x)) }
func (x AdminUserListInput) MarshalText() ([]byte, error)   { return x.MarshalJSON() }
func (x AdminUserStatusInput) LogValue() slog.Value         { return slog.StringValue(fmt.Sprint(x)) }
func (x AdminUserUpdateInput) LogValue() slog.Value         { return slog.StringValue(fmt.Sprint(x)) }
func (x AdminUserUpdateInput) MarshalText() ([]byte, error) { return x.MarshalJSON() }
func (x AuditGetInput) LogValue() slog.Value                { return slog.StringValue(fmt.Sprint(x)) }
func (x AuditLegalHoldInput) LogValue() slog.Value          { return slog.StringValue(fmt.Sprint(x)) }
func (x AuditListInput) LogValue() slog.Value               { return slog.StringValue(fmt.Sprint(x)) }
func (x AuditRetentionPolicyUpdateInput) LogValue() slog.Value {
	return slog.StringValue(fmt.Sprint(x))
}
func (x AuditSearchInput) LogValue() slog.Value               { return slog.StringValue(fmt.Sprint(x)) }
func (x DeletionRequestOutcome) LogValue() slog.Value         { return slog.StringValue(fmt.Sprint(x)) }
func (x DeletionRequestOutcome) MarshalText() ([]byte, error) { return x.MarshalJSON() }
func (x LocalePreferenceGetInput) LogValue() slog.Value       { return slog.StringValue(fmt.Sprint(x)) }
func (x LocalePreferenceSetInput) LogValue() slog.Value       { return slog.StringValue(fmt.Sprint(x)) }
func (x PrivacyArchiveHoldInput) LogValue() slog.Value        { return slog.StringValue(fmt.Sprint(x)) }
