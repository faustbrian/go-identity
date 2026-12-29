package reference

import (
	"bytes"
	"encoding"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"
)

// TestKeyHoldersLogTheirRedactedForm pins that each key holder logs only
// its redacted Format, through slog's text and JSON handlers.
func TestKeyHoldersLogTheirRedactedForm(t *testing.T) {
	t.Parallel()
	for _, value := range []any{
		APIKeyConfiguration{},
		AdminPasswordSetConfiguration{},
		AdminPrivacyArchiveHoldRequest{},
		AdminUserAnonymizeSession{},
		AdminUserStatusRequest{},
		AnonymousSigninCaptchaConfiguration{},
		AnonymousUpgradeConfiguration{},
		AuditInvestigationConfiguration{},
		AuditLegalHoldAdministrationConfiguration{},
		AuditLegalHoldRequest{},
		AuditRetentionPolicyUpdateRequest{},
		DirectorySyncHTTPRateConfiguration{},
		DurableAdmissionConfiguration{},
		EmailOTPChangeConfiguration{},
		EmailOTPResetConfiguration{},
		EmailOTPVerificationConfiguration{},
		EnterpriseSAMLIDPConfiguration{},
		EnterpriseSAMLLogoutConfiguration{},
		EnterpriseSAMLMetadataRefresh{},
		FirstPasswordConfiguration{},
		HTTPAPIKeyConfiguration{},
		HTTPAPIKeyDeleteExpiredConfiguration{},
		HTTPAdminPasswordSetConfiguration{},
		HTTPAdminSessionListConfiguration{},
		HTTPAdminSessionRevokeAllConfiguration{},
		HTTPAdminSessionRevokeConfiguration{},
		HTTPAnonymousConfiguration{},
		HTTPAuditExportConfiguration{},
		HTTPAuditGetConfiguration{},
		HTTPAuditLegalHoldConfiguration{},
		HTTPAuditListConfiguration{},
		HTTPAuditRetentionPolicyUpdateConfiguration{},
		HTTPAuditSearchConfiguration{},
		HTTPFirstPasswordConfiguration{},
		HTTPImpersonationApprovalConfiguration{},
		HTTPImpersonationConfiguration{},
		HTTPImpersonationDenialConfiguration{},
		HTTPImpersonationDirectConfiguration{},
		HTTPImpersonationQuorumConfiguration{},
		HTTPImpersonationRequestConfiguration{},
		HTTPImpersonationRevocationConfiguration{},
		HTTPMagicLinkConfiguration{},
		HTTPManagedSCIMCreateConfiguration{},
		HTTPManagedSCIMGroupsCreateConfiguration{},
		HTTPManagedSCIMGroupsDeleteConfiguration{},
		HTTPManagedSCIMGroupsPatchConfiguration{},
		HTTPManagedSCIMGroupsReadConfiguration{},
		HTTPManagedSCIMGroupsReplaceConfiguration{},
		HTTPManagedSCIMGroupsSearchConfiguration{},
		HTTPManagedSCIMReadConfiguration{},
		HTTPManagedSCIMRootSearchConfiguration{},
		HTTPManagedSCIMUsersCreateConfiguration{},
		HTTPManagedSCIMUsersDeleteConfiguration{},
		HTTPManagedSCIMUsersGetConfiguration{},
		HTTPManagedSCIMUsersListConfiguration{},
		HTTPManagedSCIMUsersPatchConfiguration{},
		HTTPManagedSCIMUsersReplaceConfiguration{},
		HTTPManagedSCIMUsersSearchConfiguration{},
		HTTPOAuthFirstPasswordConfiguration{},
		HTTPOrganizationConfiguration{},
		HTTPPasswordProtectionConfiguration{},
		HTTPPasswordResetConfiguration{},
		HTTPPrivacyArchiveHoldConfiguration{},
		HTTPRateConfiguration{},
		HTTPRegistrationVerificationConfiguration{},
		HTTPSSOBreakGlassConsumeConfiguration{},
		HTTPSSOBreakGlassIssueConfiguration{},
		HTTPSSODomainVerificationConfiguration{},
		HTTPSSOEnforcementUpdateConfiguration{},
		HTTPSSOProviderCredentialsConfiguration{},
		HTTPSSOProviderDeletionConfiguration{},
		HTTPSSOProviderDisableConfiguration{},
		HTTPSSOProviderEnableConfiguration{},
		HTTPSSOProviderRegisterOAuthConfiguration{},
		HTTPSSOProviderRegisterOIDCConfiguration{},
		HTTPSSOProviderRegisterSAMLConfiguration{},
		HTTPSSOProviderUpdateConfiguration{},
		HTTPSessionBearerIssuanceConfiguration{},
		HTTPSessionTransferConfiguration{},
		HTTPUserAnonymizationConfiguration{},
		HTTPUserStatusAdministrationConfiguration{},
		ImpersonationConfiguration{},
		ImpersonationInventoryConfiguration{},
		MFAEnrollmentConfiguration{},
		MagicLinkRequestCaptchaConfiguration{},
		ManagedSCIMConnectionConfiguration{},
		ManagedSCIMCreateAdminConfiguration{},
		OAuthConfidentialOIDCConfiguration{},
		OAuthDeviceConfiguration{},
		OAuthDynamicRegistrationConfiguration{},
		OAuthOIDCClientCreateConfiguration{},
		OAuthOrganizationAPIKeyExchangeConfiguration{},
		OAuthProxyPreviewStartRequest{},
		OAuthPublicOIDCConfiguration{},
		OAuthSessionAccessConfiguration{},
		OAuthUserAPIKeyExchangeConfiguration{},
		OAuthWorkloadConfiguration{},
		OTPSendCaptchaConfiguration{},
		OTPSendConfiguration{},
		OTPSigninCaptchaConfiguration{},
		OrganizationDeletionConfiguration{},
		OrganizationInvitationConfiguration{},
		PasskeyConfiguration{},
		PasskeySigninCaptchaConfiguration{},
		PasswordOTPLoginSendConfig{},
		PasswordResetCaptchaConfiguration{},
		PasswordSigninCaptchaConfiguration{},
		PasswordSignupCaptchaConfiguration{},
		PasswordSignupConfiguration{},
		PhoneIssuanceConfiguration{},
		PhoneOTPSigninCaptchaConfiguration{},
		PhonePasswordResetConfiguration{},
		SCIMBulkConfiguration{},
		SSOBreakGlassConsumeConfiguration{},
		SSOBreakGlassIssueConfiguration{},
		SSODomainVerificationConfiguration{},
		SSOEnforcementUpdateConfiguration{},
		SSOProviderDeletionSCIMConfiguration{},
		SSOProviderDeletionSCIMOrganizationConfiguration{},
		SelfDeletionConfiguration{},
		SocialOAuthConfiguration{},
		StoreConfiguration{},
	} {
		want := fmt.Sprint(value)
		if got := slog.AnyValue(value).Resolve(); got.Kind() != slog.KindString || got.String() != want {
			t.Errorf("%T LogValue = %v, want the string %q", value, got, want)
		}
		quoted, _ := json.Marshal(want)
		var structured bytes.Buffer
		slog.New(slog.NewJSONHandler(&structured, nil)).Info("m", "v", value)
		if !strings.Contains(structured.String(), `"v":`+string(quoted)) {
			t.Errorf("%T slog json = %q, want %s", value, structured.String(), quoted)
		}
	}
}

// TestKeyHoldersRefuseText pins that each key holder's text encoding
// answers as its JSON encoding does, refusing where that refuses.
func TestKeyHoldersRefuseText(t *testing.T) {
	t.Parallel()
	for _, value := range []any{
		AdminPrivacyArchiveHoldRequest{},
		AuditLegalHoldAdministrationConfiguration{},
		AuditLegalHoldRequest{},
		AuditRetentionPolicyUpdateRequest{},
		HTTPImpersonationConfiguration{},
		ImpersonationConfiguration{},
		SCIMBulkConfiguration{},
	} {
		text, ok := value.(encoding.TextMarshaler)
		if !ok {
			t.Errorf("%T has no MarshalText", value)
			continue
		}
		got, gotErr := text.MarshalText()
		want, wantErr := value.(json.Marshaler).MarshalJSON()
		if !bytes.Equal(got, want) || !errors.Is(gotErr, wantErr) {
			t.Errorf("%T MarshalText = %q, %v; MarshalJSON = %q, %v", value, got, gotErr, want, wantErr)
		}
	}
}
