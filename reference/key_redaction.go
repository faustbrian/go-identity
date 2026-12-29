package reference

import (
	"fmt"
	"log/slog"
)

// The types below hold key material and redact Format. Each also logs
// only that redacted form, and refuses JSON and text where it did not
// already, so no output writes its keys.

func (x APIKeyConfiguration) LogValue() slog.Value                    { return slog.StringValue(fmt.Sprint(x)) }
func (x AdminPasswordSetConfiguration) LogValue() slog.Value          { return slog.StringValue(fmt.Sprint(x)) }
func (x AdminPrivacyArchiveHoldRequest) LogValue() slog.Value         { return slog.StringValue(fmt.Sprint(x)) }
func (x AdminPrivacyArchiveHoldRequest) MarshalText() ([]byte, error) { return x.MarshalJSON() }
func (x AdminUserAnonymizeSession) LogValue() slog.Value              { return slog.StringValue(fmt.Sprint(x)) }
func (x AdminUserStatusRequest) LogValue() slog.Value                 { return slog.StringValue(fmt.Sprint(x)) }
func (x AnonymousSigninCaptchaConfiguration) LogValue() slog.Value {
	return slog.StringValue(fmt.Sprint(x))
}
func (x AnonymousUpgradeConfiguration) LogValue() slog.Value { return slog.StringValue(fmt.Sprint(x)) }
func (x AuditInvestigationConfiguration) LogValue() slog.Value {
	return slog.StringValue(fmt.Sprint(x))
}
func (x AuditLegalHoldAdministrationConfiguration) LogValue() slog.Value {
	return slog.StringValue(fmt.Sprint(x))
}
func (x AuditLegalHoldAdministrationConfiguration) MarshalText() ([]byte, error) {
	return x.MarshalJSON()
}
func (x AuditLegalHoldRequest) LogValue() slog.Value         { return slog.StringValue(fmt.Sprint(x)) }
func (x AuditLegalHoldRequest) MarshalText() ([]byte, error) { return x.MarshalJSON() }
func (x AuditRetentionPolicyUpdateRequest) LogValue() slog.Value {
	return slog.StringValue(fmt.Sprint(x))
}
func (x AuditRetentionPolicyUpdateRequest) MarshalText() ([]byte, error) { return x.MarshalJSON() }
func (x DirectorySyncHTTPRateConfiguration) LogValue() slog.Value {
	return slog.StringValue(fmt.Sprint(x))
}
func (x DurableAdmissionConfiguration) LogValue() slog.Value { return slog.StringValue(fmt.Sprint(x)) }
func (x EmailOTPChangeConfiguration) LogValue() slog.Value   { return slog.StringValue(fmt.Sprint(x)) }
func (x EmailOTPResetConfiguration) LogValue() slog.Value    { return slog.StringValue(fmt.Sprint(x)) }
func (x EmailOTPVerificationConfiguration) LogValue() slog.Value {
	return slog.StringValue(fmt.Sprint(x))
}
func (x EnterpriseSAMLIDPConfiguration) LogValue() slog.Value { return slog.StringValue(fmt.Sprint(x)) }
func (x EnterpriseSAMLLogoutConfiguration) LogValue() slog.Value {
	return slog.StringValue(fmt.Sprint(x))
}
func (x EnterpriseSAMLMetadataRefresh) LogValue() slog.Value { return slog.StringValue(fmt.Sprint(x)) }
func (x FirstPasswordConfiguration) LogValue() slog.Value    { return slog.StringValue(fmt.Sprint(x)) }
func (x HTTPAPIKeyConfiguration) LogValue() slog.Value       { return slog.StringValue(fmt.Sprint(x)) }
func (x HTTPAPIKeyDeleteExpiredConfiguration) LogValue() slog.Value {
	return slog.StringValue(fmt.Sprint(x))
}
func (x HTTPAdminPasswordSetConfiguration) LogValue() slog.Value {
	return slog.StringValue(fmt.Sprint(x))
}
func (x HTTPAdminSessionListConfiguration) LogValue() slog.Value {
	return slog.StringValue(fmt.Sprint(x))
}
func (x HTTPAdminSessionRevokeAllConfiguration) LogValue() slog.Value {
	return slog.StringValue(fmt.Sprint(x))
}
func (x HTTPAdminSessionRevokeConfiguration) LogValue() slog.Value {
	return slog.StringValue(fmt.Sprint(x))
}
func (x HTTPAnonymousConfiguration) LogValue() slog.Value   { return slog.StringValue(fmt.Sprint(x)) }
func (x HTTPAuditExportConfiguration) LogValue() slog.Value { return slog.StringValue(fmt.Sprint(x)) }
func (x HTTPAuditGetConfiguration) LogValue() slog.Value    { return slog.StringValue(fmt.Sprint(x)) }
func (x HTTPAuditLegalHoldConfiguration) LogValue() slog.Value {
	return slog.StringValue(fmt.Sprint(x))
}
func (x HTTPAuditListConfiguration) LogValue() slog.Value { return slog.StringValue(fmt.Sprint(x)) }
func (x HTTPAuditRetentionPolicyUpdateConfiguration) LogValue() slog.Value {
	return slog.StringValue(fmt.Sprint(x))
}
func (x HTTPAuditSearchConfiguration) LogValue() slog.Value   { return slog.StringValue(fmt.Sprint(x)) }
func (x HTTPFirstPasswordConfiguration) LogValue() slog.Value { return slog.StringValue(fmt.Sprint(x)) }
func (x HTTPImpersonationApprovalConfiguration) LogValue() slog.Value {
	return slog.StringValue(fmt.Sprint(x))
}
func (x HTTPImpersonationConfiguration) LogValue() slog.Value         { return slog.StringValue(fmt.Sprint(x)) }
func (x HTTPImpersonationConfiguration) MarshalText() ([]byte, error) { return x.MarshalJSON() }
func (x HTTPImpersonationDenialConfiguration) LogValue() slog.Value {
	return slog.StringValue(fmt.Sprint(x))
}
func (x HTTPImpersonationDirectConfiguration) LogValue() slog.Value {
	return slog.StringValue(fmt.Sprint(x))
}
func (x HTTPImpersonationQuorumConfiguration) LogValue() slog.Value {
	return slog.StringValue(fmt.Sprint(x))
}
func (x HTTPImpersonationRequestConfiguration) LogValue() slog.Value {
	return slog.StringValue(fmt.Sprint(x))
}
func (x HTTPImpersonationRevocationConfiguration) LogValue() slog.Value {
	return slog.StringValue(fmt.Sprint(x))
}
func (x HTTPMagicLinkConfiguration) LogValue() slog.Value { return slog.StringValue(fmt.Sprint(x)) }
func (x HTTPManagedSCIMCreateConfiguration) LogValue() slog.Value {
	return slog.StringValue(fmt.Sprint(x))
}
func (x HTTPManagedSCIMGroupsCreateConfiguration) LogValue() slog.Value {
	return slog.StringValue(fmt.Sprint(x))
}
func (x HTTPManagedSCIMGroupsDeleteConfiguration) LogValue() slog.Value {
	return slog.StringValue(fmt.Sprint(x))
}
func (x HTTPManagedSCIMGroupsPatchConfiguration) LogValue() slog.Value {
	return slog.StringValue(fmt.Sprint(x))
}
func (x HTTPManagedSCIMGroupsReadConfiguration) LogValue() slog.Value {
	return slog.StringValue(fmt.Sprint(x))
}
func (x HTTPManagedSCIMGroupsReplaceConfiguration) LogValue() slog.Value {
	return slog.StringValue(fmt.Sprint(x))
}
func (x HTTPManagedSCIMGroupsSearchConfiguration) LogValue() slog.Value {
	return slog.StringValue(fmt.Sprint(x))
}
func (x HTTPManagedSCIMReadConfiguration) LogValue() slog.Value {
	return slog.StringValue(fmt.Sprint(x))
}
func (x HTTPManagedSCIMRootSearchConfiguration) LogValue() slog.Value {
	return slog.StringValue(fmt.Sprint(x))
}
func (x HTTPManagedSCIMUsersCreateConfiguration) LogValue() slog.Value {
	return slog.StringValue(fmt.Sprint(x))
}
func (x HTTPManagedSCIMUsersDeleteConfiguration) LogValue() slog.Value {
	return slog.StringValue(fmt.Sprint(x))
}
func (x HTTPManagedSCIMUsersGetConfiguration) LogValue() slog.Value {
	return slog.StringValue(fmt.Sprint(x))
}
func (x HTTPManagedSCIMUsersListConfiguration) LogValue() slog.Value {
	return slog.StringValue(fmt.Sprint(x))
}
func (x HTTPManagedSCIMUsersPatchConfiguration) LogValue() slog.Value {
	return slog.StringValue(fmt.Sprint(x))
}
func (x HTTPManagedSCIMUsersReplaceConfiguration) LogValue() slog.Value {
	return slog.StringValue(fmt.Sprint(x))
}
func (x HTTPManagedSCIMUsersSearchConfiguration) LogValue() slog.Value {
	return slog.StringValue(fmt.Sprint(x))
}
func (x HTTPOAuthFirstPasswordConfiguration) LogValue() slog.Value {
	return slog.StringValue(fmt.Sprint(x))
}
func (x HTTPOrganizationConfiguration) LogValue() slog.Value { return slog.StringValue(fmt.Sprint(x)) }
func (x HTTPPasswordProtectionConfiguration) LogValue() slog.Value {
	return slog.StringValue(fmt.Sprint(x))
}
func (x HTTPPasswordResetConfiguration) LogValue() slog.Value { return slog.StringValue(fmt.Sprint(x)) }
func (x HTTPPrivacyArchiveHoldConfiguration) LogValue() slog.Value {
	return slog.StringValue(fmt.Sprint(x))
}
func (x HTTPRateConfiguration) LogValue() slog.Value { return slog.StringValue(fmt.Sprint(x)) }
func (x HTTPRegistrationVerificationConfiguration) LogValue() slog.Value {
	return slog.StringValue(fmt.Sprint(x))
}
func (x HTTPSSOBreakGlassConsumeConfiguration) LogValue() slog.Value {
	return slog.StringValue(fmt.Sprint(x))
}
func (x HTTPSSOBreakGlassIssueConfiguration) LogValue() slog.Value {
	return slog.StringValue(fmt.Sprint(x))
}
func (x HTTPSSODomainVerificationConfiguration) LogValue() slog.Value {
	return slog.StringValue(fmt.Sprint(x))
}
func (x HTTPSSOEnforcementUpdateConfiguration) LogValue() slog.Value {
	return slog.StringValue(fmt.Sprint(x))
}
func (x HTTPSSOProviderCredentialsConfiguration) LogValue() slog.Value {
	return slog.StringValue(fmt.Sprint(x))
}
func (x HTTPSSOProviderDeletionConfiguration) LogValue() slog.Value {
	return slog.StringValue(fmt.Sprint(x))
}
func (x HTTPSSOProviderDisableConfiguration) LogValue() slog.Value {
	return slog.StringValue(fmt.Sprint(x))
}
func (x HTTPSSOProviderEnableConfiguration) LogValue() slog.Value {
	return slog.StringValue(fmt.Sprint(x))
}
func (x HTTPSSOProviderRegisterOAuthConfiguration) LogValue() slog.Value {
	return slog.StringValue(fmt.Sprint(x))
}
func (x HTTPSSOProviderRegisterOIDCConfiguration) LogValue() slog.Value {
	return slog.StringValue(fmt.Sprint(x))
}
func (x HTTPSSOProviderRegisterSAMLConfiguration) LogValue() slog.Value {
	return slog.StringValue(fmt.Sprint(x))
}
func (x HTTPSSOProviderUpdateConfiguration) LogValue() slog.Value {
	return slog.StringValue(fmt.Sprint(x))
}
func (x HTTPSessionBearerIssuanceConfiguration) LogValue() slog.Value {
	return slog.StringValue(fmt.Sprint(x))
}
func (x HTTPSessionTransferConfiguration) LogValue() slog.Value {
	return slog.StringValue(fmt.Sprint(x))
}
func (x HTTPUserAnonymizationConfiguration) LogValue() slog.Value {
	return slog.StringValue(fmt.Sprint(x))
}
func (x HTTPUserStatusAdministrationConfiguration) LogValue() slog.Value {
	return slog.StringValue(fmt.Sprint(x))
}
func (x ImpersonationConfiguration) LogValue() slog.Value         { return slog.StringValue(fmt.Sprint(x)) }
func (x ImpersonationConfiguration) MarshalText() ([]byte, error) { return x.MarshalJSON() }
func (x ImpersonationInventoryConfiguration) LogValue() slog.Value {
	return slog.StringValue(fmt.Sprint(x))
}
func (x MFAEnrollmentConfiguration) LogValue() slog.Value { return slog.StringValue(fmt.Sprint(x)) }
func (x MagicLinkRequestCaptchaConfiguration) LogValue() slog.Value {
	return slog.StringValue(fmt.Sprint(x))
}
func (x ManagedSCIMConnectionConfiguration) LogValue() slog.Value {
	return slog.StringValue(fmt.Sprint(x))
}
func (x ManagedSCIMCreateAdminConfiguration) LogValue() slog.Value {
	return slog.StringValue(fmt.Sprint(x))
}
func (x OAuthConfidentialOIDCConfiguration) LogValue() slog.Value {
	return slog.StringValue(fmt.Sprint(x))
}
func (x OAuthDeviceConfiguration) LogValue() slog.Value { return slog.StringValue(fmt.Sprint(x)) }
func (x OAuthDynamicRegistrationConfiguration) LogValue() slog.Value {
	return slog.StringValue(fmt.Sprint(x))
}
func (x OAuthOIDCClientCreateConfiguration) LogValue() slog.Value {
	return slog.StringValue(fmt.Sprint(x))
}
func (x OAuthOrganizationAPIKeyExchangeConfiguration) LogValue() slog.Value {
	return slog.StringValue(fmt.Sprint(x))
}
func (x OAuthProxyPreviewStartRequest) LogValue() slog.Value { return slog.StringValue(fmt.Sprint(x)) }
func (x OAuthPublicOIDCConfiguration) LogValue() slog.Value  { return slog.StringValue(fmt.Sprint(x)) }
func (x OAuthSessionAccessConfiguration) LogValue() slog.Value {
	return slog.StringValue(fmt.Sprint(x))
}
func (x OAuthUserAPIKeyExchangeConfiguration) LogValue() slog.Value {
	return slog.StringValue(fmt.Sprint(x))
}
func (x OAuthWorkloadConfiguration) LogValue() slog.Value    { return slog.StringValue(fmt.Sprint(x)) }
func (x OTPSendCaptchaConfiguration) LogValue() slog.Value   { return slog.StringValue(fmt.Sprint(x)) }
func (x OTPSendConfiguration) LogValue() slog.Value          { return slog.StringValue(fmt.Sprint(x)) }
func (x OTPSigninCaptchaConfiguration) LogValue() slog.Value { return slog.StringValue(fmt.Sprint(x)) }
func (x OrganizationDeletionConfiguration) LogValue() slog.Value {
	return slog.StringValue(fmt.Sprint(x))
}
func (x OrganizationInvitationConfiguration) LogValue() slog.Value {
	return slog.StringValue(fmt.Sprint(x))
}
func (x PasskeyConfiguration) LogValue() slog.Value { return slog.StringValue(fmt.Sprint(x)) }
func (x PasskeySigninCaptchaConfiguration) LogValue() slog.Value {
	return slog.StringValue(fmt.Sprint(x))
}
func (x PasswordOTPLoginSendConfig) LogValue() slog.Value { return slog.StringValue(fmt.Sprint(x)) }
func (x PasswordResetCaptchaConfiguration) LogValue() slog.Value {
	return slog.StringValue(fmt.Sprint(x))
}
func (x PasswordSigninCaptchaConfiguration) LogValue() slog.Value {
	return slog.StringValue(fmt.Sprint(x))
}
func (x PasswordSignupCaptchaConfiguration) LogValue() slog.Value {
	return slog.StringValue(fmt.Sprint(x))
}
func (x PasswordSignupConfiguration) LogValue() slog.Value { return slog.StringValue(fmt.Sprint(x)) }
func (x PhoneIssuanceConfiguration) LogValue() slog.Value  { return slog.StringValue(fmt.Sprint(x)) }
func (x PhoneOTPSigninCaptchaConfiguration) LogValue() slog.Value {
	return slog.StringValue(fmt.Sprint(x))
}
func (x PhonePasswordResetConfiguration) LogValue() slog.Value {
	return slog.StringValue(fmt.Sprint(x))
}
func (x SCIMBulkConfiguration) LogValue() slog.Value         { return slog.StringValue(fmt.Sprint(x)) }
func (x SCIMBulkConfiguration) MarshalText() ([]byte, error) { return x.MarshalJSON() }
func (x SSOBreakGlassConsumeConfiguration) LogValue() slog.Value {
	return slog.StringValue(fmt.Sprint(x))
}
func (x SSOBreakGlassIssueConfiguration) LogValue() slog.Value {
	return slog.StringValue(fmt.Sprint(x))
}
func (x SSODomainVerificationConfiguration) LogValue() slog.Value {
	return slog.StringValue(fmt.Sprint(x))
}
func (x SSOEnforcementUpdateConfiguration) LogValue() slog.Value {
	return slog.StringValue(fmt.Sprint(x))
}
func (x SSOProviderDeletionSCIMConfiguration) LogValue() slog.Value {
	return slog.StringValue(fmt.Sprint(x))
}
func (x SSOProviderDeletionSCIMOrganizationConfiguration) LogValue() slog.Value {
	return slog.StringValue(fmt.Sprint(x))
}
func (x SelfDeletionConfiguration) LogValue() slog.Value { return slog.StringValue(fmt.Sprint(x)) }
func (x SocialOAuthConfiguration) LogValue() slog.Value  { return slog.StringValue(fmt.Sprint(x)) }
func (x StoreConfiguration) LogValue() slog.Value        { return slog.StringValue(fmt.Sprint(x)) }
