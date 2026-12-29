package reference

import (
	"fmt"
	"io"
	"log/slog"

	"github.com/faustbrian/go-identity/session"
)

// The types below hold key material, or a value that redacts it, in an
// unexported field. fmt prints an unexported field raw without calling its
// Format, so each holder redacts itself and refuses JSON and text.

func (HTTPAdminAuthorizationConfiguration) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "reference.HTTPAdminAuthorizationConfiguration(redacted)")
}
func (HTTPAdminAuthorizationConfiguration) LogValue() slog.Value {
	return slog.StringValue("reference.HTTPAdminAuthorizationConfiguration(redacted)")
}
func (HTTPAdminAuthorizationConfiguration) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (HTTPAdminAuthorizationConfiguration) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

func (UserStatusAdministrationConfiguration) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "reference.UserStatusAdministrationConfiguration(redacted)")
}
func (UserStatusAdministrationConfiguration) LogValue() slog.Value {
	return slog.StringValue("reference.UserStatusAdministrationConfiguration(redacted)")
}
func (UserStatusAdministrationConfiguration) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (UserStatusAdministrationConfiguration) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

func (*adminAuthorizationState) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "reference.adminAuthorizationState(redacted)")
}
func (*adminAuthorizationState) LogValue() slog.Value {
	return slog.StringValue("reference.adminAuthorizationState(redacted)")
}
func (*adminAuthorizationState) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (*adminAuthorizationState) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

func (anonymousHTTPState) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "reference.anonymousHTTPState(redacted)")
}
func (anonymousHTTPState) LogValue() slog.Value {
	return slog.StringValue("reference.anonymousHTTPState(redacted)")
}
func (anonymousHTTPState) MarshalJSON() ([]byte, error) { return nil, session.ErrSecretSerialization }
func (anonymousHTTPState) MarshalText() ([]byte, error) { return nil, session.ErrSecretSerialization }

func (apiKeyHTTPState) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "reference.apiKeyHTTPState(redacted)")
}
func (apiKeyHTTPState) LogValue() slog.Value {
	return slog.StringValue("reference.apiKeyHTTPState(redacted)")
}
func (apiKeyHTTPState) MarshalJSON() ([]byte, error) { return nil, session.ErrSecretSerialization }
func (apiKeyHTTPState) MarshalText() ([]byte, error) { return nil, session.ErrSecretSerialization }

func (auditExportService) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "reference.auditExportService(redacted)")
}
func (auditExportService) LogValue() slog.Value {
	return slog.StringValue("reference.auditExportService(redacted)")
}
func (auditExportService) MarshalJSON() ([]byte, error) { return nil, session.ErrSecretSerialization }
func (auditExportService) MarshalText() ([]byte, error) { return nil, session.ErrSecretSerialization }

func (directoryProviderSourceAdoptionState) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "reference.directoryProviderSourceAdoptionState(redacted)")
}
func (directoryProviderSourceAdoptionState) LogValue() slog.Value {
	return slog.StringValue("reference.directoryProviderSourceAdoptionState(redacted)")
}
func (directoryProviderSourceAdoptionState) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (directoryProviderSourceAdoptionState) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

func (directorySyncState) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "reference.directorySyncState(redacted)")
}
func (directorySyncState) LogValue() slog.Value {
	return slog.StringValue("reference.directorySyncState(redacted)")
}
func (directorySyncState) MarshalJSON() ([]byte, error) { return nil, session.ErrSecretSerialization }
func (directorySyncState) MarshalText() ([]byte, error) { return nil, session.ErrSecretSerialization }

func (magicLinkHTTPState) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "reference.magicLinkHTTPState(redacted)")
}
func (magicLinkHTTPState) LogValue() slog.Value {
	return slog.StringValue("reference.magicLinkHTTPState(redacted)")
}
func (magicLinkHTTPState) MarshalJSON() ([]byte, error) { return nil, session.ErrSecretSerialization }
func (magicLinkHTTPState) MarshalText() ([]byte, error) { return nil, session.ErrSecretSerialization }

func (magicLinkTOTPState) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "reference.magicLinkTOTPState(redacted)")
}
func (magicLinkTOTPState) LogValue() slog.Value {
	return slog.StringValue("reference.magicLinkTOTPState(redacted)")
}
func (magicLinkTOTPState) MarshalJSON() ([]byte, error) { return nil, session.ErrSecretSerialization }
func (magicLinkTOTPState) MarshalText() ([]byte, error) { return nil, session.ErrSecretSerialization }

func (managedSCIMUsersState) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "reference.managedSCIMUsersState(redacted)")
}
func (managedSCIMUsersState) LogValue() slog.Value {
	return slog.StringValue("reference.managedSCIMUsersState(redacted)")
}
func (managedSCIMUsersState) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (managedSCIMUsersState) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

func (mfaActiveStepUpHTTPState) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "reference.mfaActiveStepUpHTTPState(redacted)")
}
func (mfaActiveStepUpHTTPState) LogValue() slog.Value {
	return slog.StringValue("reference.mfaActiveStepUpHTTPState(redacted)")
}
func (mfaActiveStepUpHTTPState) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (mfaActiveStepUpHTTPState) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

func (mfaDisableHTTPState) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "reference.mfaDisableHTTPState(redacted)")
}
func (mfaDisableHTTPState) LogValue() slog.Value {
	return slog.StringValue("reference.mfaDisableHTTPState(redacted)")
}
func (mfaDisableHTTPState) MarshalJSON() ([]byte, error) { return nil, session.ErrSecretSerialization }
func (mfaDisableHTTPState) MarshalText() ([]byte, error) { return nil, session.ErrSecretSerialization }

func (mfaEnrollmentHTTPState) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "reference.mfaEnrollmentHTTPState(redacted)")
}
func (mfaEnrollmentHTTPState) LogValue() slog.Value {
	return slog.StringValue("reference.mfaEnrollmentHTTPState(redacted)")
}
func (mfaEnrollmentHTTPState) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (mfaEnrollmentHTTPState) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

func (mfaFactorUpdateHTTPState) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "reference.mfaFactorUpdateHTTPState(redacted)")
}
func (mfaFactorUpdateHTTPState) LogValue() slog.Value {
	return slog.StringValue("reference.mfaFactorUpdateHTTPState(redacted)")
}
func (mfaFactorUpdateHTTPState) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (mfaFactorUpdateHTTPState) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

func (mfaHTTPState) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "reference.mfaHTTPState(redacted)")
}
func (mfaHTTPState) LogValue() slog.Value {
	return slog.StringValue("reference.mfaHTTPState(redacted)")
}
func (mfaHTTPState) MarshalJSON() ([]byte, error) { return nil, session.ErrSecretSerialization }
func (mfaHTTPState) MarshalText() ([]byte, error) { return nil, session.ErrSecretSerialization }

func (mfaOTPActiveStepUpHTTPState) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "reference.mfaOTPActiveStepUpHTTPState(redacted)")
}
func (mfaOTPActiveStepUpHTTPState) LogValue() slog.Value {
	return slog.StringValue("reference.mfaOTPActiveStepUpHTTPState(redacted)")
}
func (mfaOTPActiveStepUpHTTPState) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (mfaOTPActiveStepUpHTTPState) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

func (mfaSecurityKeyStepUpHTTPState) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "reference.mfaSecurityKeyStepUpHTTPState(redacted)")
}
func (mfaSecurityKeyStepUpHTTPState) LogValue() slog.Value {
	return slog.StringValue("reference.mfaSecurityKeyStepUpHTTPState(redacted)")
}
func (mfaSecurityKeyStepUpHTTPState) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (mfaSecurityKeyStepUpHTTPState) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

func (mfaRecoveryRegenerationHTTPState) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "reference.mfaRecoveryRegenerationHTTPState(redacted)")
}
func (mfaRecoveryRegenerationHTTPState) LogValue() slog.Value {
	return slog.StringValue("reference.mfaRecoveryRegenerationHTTPState(redacted)")
}
func (mfaRecoveryRegenerationHTTPState) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (mfaRecoveryRegenerationHTTPState) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

func (mfaTrustedDeviceRevokeHTTPState) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "reference.mfaTrustedDeviceRevokeHTTPState(redacted)")
}
func (mfaTrustedDeviceRevokeHTTPState) LogValue() slog.Value {
	return slog.StringValue("reference.mfaTrustedDeviceRevokeHTTPState(redacted)")
}
func (mfaTrustedDeviceRevokeHTTPState) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (mfaTrustedDeviceRevokeHTTPState) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

func (organizationDeletionDelivery) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "reference.organizationDeletionDelivery(redacted)")
}
func (organizationDeletionDelivery) LogValue() slog.Value {
	return slog.StringValue("reference.organizationDeletionDelivery(redacted)")
}
func (organizationDeletionDelivery) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (organizationDeletionDelivery) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

func (organizationDeletionOAuth) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "reference.organizationDeletionOAuth(redacted)")
}
func (organizationDeletionOAuth) LogValue() slog.Value {
	return slog.StringValue("reference.organizationDeletionOAuth(redacted)")
}
func (organizationDeletionOAuth) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (organizationDeletionOAuth) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

func (*organizationDeletionState) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "reference.organizationDeletionState(redacted)")
}
func (*organizationDeletionState) LogValue() slog.Value {
	return slog.StringValue("reference.organizationDeletionState(redacted)")
}
func (*organizationDeletionState) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (*organizationDeletionState) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

func (organizationHTTPState) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "reference.organizationHTTPState(redacted)")
}
func (organizationHTTPState) LogValue() slog.Value {
	return slog.StringValue("reference.organizationHTTPState(redacted)")
}
func (organizationHTTPState) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (organizationHTTPState) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

func (passkeyHTTPState) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "reference.passkeyHTTPState(redacted)")
}
func (passkeyHTTPState) LogValue() slog.Value {
	return slog.StringValue("reference.passkeyHTTPState(redacted)")
}
func (passkeyHTTPState) MarshalJSON() ([]byte, error) { return nil, session.ErrSecretSerialization }
func (passkeyHTTPState) MarshalText() ([]byte, error) { return nil, session.ErrSecretSerialization }

func (passwordChangeHTTPState) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "reference.passwordChangeHTTPState(redacted)")
}
func (passwordChangeHTTPState) LogValue() slog.Value {
	return slog.StringValue("reference.passwordChangeHTTPState(redacted)")
}
func (passwordChangeHTTPState) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (passwordChangeHTTPState) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

func (passwordOTPSendState) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "reference.passwordOTPSendState(redacted)")
}
func (passwordOTPSendState) LogValue() slog.Value {
	return slog.StringValue("reference.passwordOTPSendState(redacted)")
}
func (passwordOTPSendState) MarshalJSON() ([]byte, error) { return nil, session.ErrSecretSerialization }
func (passwordOTPSendState) MarshalText() ([]byte, error) { return nil, session.ErrSecretSerialization }

func (passwordResetHTTPState) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "reference.passwordResetHTTPState(redacted)")
}
func (passwordResetHTTPState) LogValue() slog.Value {
	return slog.StringValue("reference.passwordResetHTTPState(redacted)")
}
func (passwordResetHTTPState) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (passwordResetHTTPState) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

func (passwordVerificationHTTPState) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "reference.passwordVerificationHTTPState(redacted)")
}
func (passwordVerificationHTTPState) LogValue() slog.Value {
	return slog.StringValue("reference.passwordVerificationHTTPState(redacted)")
}
func (passwordVerificationHTTPState) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (passwordVerificationHTTPState) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

func (phoneSigninState) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "reference.phoneSigninState(redacted)")
}
func (phoneSigninState) LogValue() slog.Value {
	return slog.StringValue("reference.phoneSigninState(redacted)")
}
func (phoneSigninState) MarshalJSON() ([]byte, error) { return nil, session.ErrSecretSerialization }
func (phoneSigninState) MarshalText() ([]byte, error) { return nil, session.ErrSecretSerialization }

func (registrationVerificationHTTPState) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "reference.registrationVerificationHTTPState(redacted)")
}
func (registrationVerificationHTTPState) LogValue() slog.Value {
	return slog.StringValue("reference.registrationVerificationHTTPState(redacted)")
}
func (registrationVerificationHTTPState) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (registrationVerificationHTTPState) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

func (scimBulkState) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "reference.scimBulkState(redacted)")
}
func (scimBulkState) LogValue() slog.Value {
	return slog.StringValue("reference.scimBulkState(redacted)")
}
func (scimBulkState) MarshalJSON() ([]byte, error) { return nil, session.ErrSecretSerialization }
func (scimBulkState) MarshalText() ([]byte, error) { return nil, session.ErrSecretSerialization }

func (sessionState) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "reference.sessionState(redacted)")
}
func (sessionState) LogValue() slog.Value {
	return slog.StringValue("reference.sessionState(redacted)")
}
func (sessionState) MarshalJSON() ([]byte, error) { return nil, session.ErrSecretSerialization }
func (sessionState) MarshalText() ([]byte, error) { return nil, session.ErrSecretSerialization }

func (ssoBreakGlassConsumeState) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "reference.ssoBreakGlassConsumeState(redacted)")
}
func (ssoBreakGlassConsumeState) LogValue() slog.Value {
	return slog.StringValue("reference.ssoBreakGlassConsumeState(redacted)")
}
func (ssoBreakGlassConsumeState) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (ssoBreakGlassConsumeState) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

func (ssoBreakGlassIssueState) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "reference.ssoBreakGlassIssueState(redacted)")
}
func (ssoBreakGlassIssueState) LogValue() slog.Value {
	return slog.StringValue("reference.ssoBreakGlassIssueState(redacted)")
}
func (ssoBreakGlassIssueState) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (ssoBreakGlassIssueState) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

func (ssoDomainVerificationState) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "reference.ssoDomainVerificationState(redacted)")
}
func (ssoDomainVerificationState) LogValue() slog.Value {
	return slog.StringValue("reference.ssoDomainVerificationState(redacted)")
}
func (ssoDomainVerificationState) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (ssoDomainVerificationState) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

func (ssoEnforcementUpdateState) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "reference.ssoEnforcementUpdateState(redacted)")
}
func (ssoEnforcementUpdateState) LogValue() slog.Value {
	return slog.StringValue("reference.ssoEnforcementUpdateState(redacted)")
}
func (ssoEnforcementUpdateState) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (ssoEnforcementUpdateState) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

func (ssoProviderCredentialsState) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "reference.ssoProviderCredentialsState(redacted)")
}
func (ssoProviderCredentialsState) LogValue() slog.Value {
	return slog.StringValue("reference.ssoProviderCredentialsState(redacted)")
}
func (ssoProviderCredentialsState) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (ssoProviderCredentialsState) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

func (ssoProviderDeletionAuditState) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "reference.ssoProviderDeletionAuditState(redacted)")
}
func (ssoProviderDeletionAuditState) LogValue() slog.Value {
	return slog.StringValue("reference.ssoProviderDeletionAuditState(redacted)")
}
func (ssoProviderDeletionAuditState) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (ssoProviderDeletionAuditState) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

func (ssoProviderDeletionAuthorizationCacheState) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "reference.ssoProviderDeletionAuthorizationCacheState(redacted)")
}
func (ssoProviderDeletionAuthorizationCacheState) LogValue() slog.Value {
	return slog.StringValue("reference.ssoProviderDeletionAuthorizationCacheState(redacted)")
}
func (ssoProviderDeletionAuthorizationCacheState) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (ssoProviderDeletionAuthorizationCacheState) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

func (ssoProviderDeletionAuthorizationState) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "reference.ssoProviderDeletionAuthorizationState(redacted)")
}
func (ssoProviderDeletionAuthorizationState) LogValue() slog.Value {
	return slog.StringValue("reference.ssoProviderDeletionAuthorizationState(redacted)")
}
func (ssoProviderDeletionAuthorizationState) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (ssoProviderDeletionAuthorizationState) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

func (ssoProviderDeletionOIDCCredentialState) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "reference.ssoProviderDeletionOIDCCredentialState(redacted)")
}
func (ssoProviderDeletionOIDCCredentialState) LogValue() slog.Value {
	return slog.StringValue("reference.ssoProviderDeletionOIDCCredentialState(redacted)")
}
func (ssoProviderDeletionOIDCCredentialState) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (ssoProviderDeletionOIDCCredentialState) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

func (ssoProviderDeletionOrganizationState) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "reference.ssoProviderDeletionOrganizationState(redacted)")
}
func (ssoProviderDeletionOrganizationState) LogValue() slog.Value {
	return slog.StringValue("reference.ssoProviderDeletionOrganizationState(redacted)")
}
func (ssoProviderDeletionOrganizationState) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (ssoProviderDeletionOrganizationState) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

func (ssoProviderDeletionSCIMState) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "reference.ssoProviderDeletionSCIMState(redacted)")
}
func (ssoProviderDeletionSCIMState) LogValue() slog.Value {
	return slog.StringValue("reference.ssoProviderDeletionSCIMState(redacted)")
}
func (ssoProviderDeletionSCIMState) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (ssoProviderDeletionSCIMState) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

func (ssoProviderDeletionSessionState) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "reference.ssoProviderDeletionSessionState(redacted)")
}
func (ssoProviderDeletionSessionState) LogValue() slog.Value {
	return slog.StringValue("reference.ssoProviderDeletionSessionState(redacted)")
}
func (ssoProviderDeletionSessionState) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (ssoProviderDeletionSessionState) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

func (ssoProviderDeletionState) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "reference.ssoProviderDeletionState(redacted)")
}
func (ssoProviderDeletionState) LogValue() slog.Value {
	return slog.StringValue("reference.ssoProviderDeletionState(redacted)")
}
func (ssoProviderDeletionState) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (ssoProviderDeletionState) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

func (ssoProviderDisableState) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "reference.ssoProviderDisableState(redacted)")
}
func (ssoProviderDisableState) LogValue() slog.Value {
	return slog.StringValue("reference.ssoProviderDisableState(redacted)")
}
func (ssoProviderDisableState) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (ssoProviderDisableState) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

func (ssoProviderEnableState) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "reference.ssoProviderEnableState(redacted)")
}
func (ssoProviderEnableState) LogValue() slog.Value {
	return slog.StringValue("reference.ssoProviderEnableState(redacted)")
}
func (ssoProviderEnableState) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (ssoProviderEnableState) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

func (ssoProviderInventoryState) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "reference.ssoProviderInventoryState(redacted)")
}
func (ssoProviderInventoryState) LogValue() slog.Value {
	return slog.StringValue("reference.ssoProviderInventoryState(redacted)")
}
func (ssoProviderInventoryState) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (ssoProviderInventoryState) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

func (ssoProviderRegisterOIDCState) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "reference.ssoProviderRegisterOIDCState(redacted)")
}
func (ssoProviderRegisterOIDCState) LogValue() slog.Value {
	return slog.StringValue("reference.ssoProviderRegisterOIDCState(redacted)")
}
func (ssoProviderRegisterOIDCState) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (ssoProviderRegisterOIDCState) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

func (ssoProviderUpdateState) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "reference.ssoProviderUpdateState(redacted)")
}
func (ssoProviderUpdateState) LogValue() slog.Value {
	return slog.StringValue("reference.ssoProviderUpdateState(redacted)")
}
func (ssoProviderUpdateState) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (ssoProviderUpdateState) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

func (*storeState) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "reference.storeState(redacted)")
}
func (*storeState) LogValue() slog.Value         { return slog.StringValue("reference.storeState(redacted)") }
func (*storeState) MarshalJSON() ([]byte, error) { return nil, session.ErrSecretSerialization }
func (*storeState) MarshalText() ([]byte, error) { return nil, session.ErrSecretSerialization }

func (userStatusAdministrationState) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "reference.userStatusAdministrationState(redacted)")
}
func (userStatusAdministrationState) LogValue() slog.Value {
	return slog.StringValue("reference.userStatusAdministrationState(redacted)")
}
func (userStatusAdministrationState) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (userStatusAdministrationState) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

func (usernameState) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "reference.usernameState(redacted)")
}
func (usernameState) LogValue() slog.Value {
	return slog.StringValue("reference.usernameState(redacted)")
}
func (usernameState) MarshalJSON() ([]byte, error) { return nil, session.ErrSecretSerialization }
func (usernameState) MarshalText() ([]byte, error) { return nil, session.ErrSecretSerialization }

// ssoProviderRegisterSAMLState would otherwise promote these methods from
// its embedded OIDC state, naming that type and dereferencing a nil one.
func (ssoProviderRegisterSAMLState) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "reference.ssoProviderRegisterSAMLState(redacted)")
}
func (ssoProviderRegisterSAMLState) LogValue() slog.Value {
	return slog.StringValue("reference.ssoProviderRegisterSAMLState(redacted)")
}
func (ssoProviderRegisterSAMLState) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (ssoProviderRegisterSAMLState) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

func (*auditInvestigation) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "reference.auditInvestigation(redacted)")
}
func (*auditInvestigation) LogValue() slog.Value {
	return slog.StringValue("reference.auditInvestigation(redacted)")
}
func (*auditInvestigation) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (*auditInvestigation) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

func (emailOTPResetState) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "reference.emailOTPResetState(redacted)")
}
func (emailOTPResetState) LogValue() slog.Value {
	return slog.StringValue("reference.emailOTPResetState(redacted)")
}
func (emailOTPResetState) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (emailOTPResetState) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

func (passkeyKeyedOptionsInput) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "reference.passkeyKeyedOptionsInput(redacted)")
}
func (passkeyKeyedOptionsInput) LogValue() slog.Value {
	return slog.StringValue("reference.passkeyKeyedOptionsInput(redacted)")
}
func (passkeyKeyedOptionsInput) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (passkeyKeyedOptionsInput) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

func (magicTOTPInput) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "reference.magicTOTPInput(redacted)")
}
func (magicTOTPInput) LogValue() slog.Value {
	return slog.StringValue("reference.magicTOTPInput(redacted)")
}
func (magicTOTPInput) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (magicTOTPInput) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (nativeMFAOriginalInput) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "reference.nativeMFAOriginalInput(redacted)")
}
func (nativeMFAOriginalInput) LogValue() slog.Value {
	return slog.StringValue("reference.nativeMFAOriginalInput(redacted)")
}
func (nativeMFAOriginalInput) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (nativeMFAOriginalInput) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (passwordOTPCompletionPhase) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "reference.passwordOTPCompletionPhase(redacted)")
}
func (passwordOTPCompletionPhase) LogValue() slog.Value {
	return slog.StringValue("reference.passwordOTPCompletionPhase(redacted)")
}
func (passwordOTPCompletionPhase) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (passwordOTPCompletionPhase) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (passwordOTPSendOutput) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "reference.passwordOTPSendOutput(redacted)")
}
func (passwordOTPSendOutput) LogValue() slog.Value {
	return slog.StringValue("reference.passwordOTPSendOutput(redacted)")
}
func (passwordOTPSendOutput) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (passwordOTPSendOutput) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (passwordOTPSendPhase) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "reference.passwordOTPSendPhase(redacted)")
}
func (passwordOTPSendPhase) LogValue() slog.Value {
	return slog.StringValue("reference.passwordOTPSendPhase(redacted)")
}
func (passwordOTPSendPhase) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (passwordOTPSendPhase) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (providerAccessTokenHTTPRate) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "reference.providerAccessTokenHTTPRate(redacted)")
}
func (providerAccessTokenHTTPRate) LogValue() slog.Value {
	return slog.StringValue("reference.providerAccessTokenHTTPRate(redacted)")
}
func (providerAccessTokenHTTPRate) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (providerAccessTokenHTTPRate) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (trustedDeviceUseOriginal) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "reference.trustedDeviceUseOriginal(redacted)")
}
func (trustedDeviceUseOriginal) LogValue() slog.Value {
	return slog.StringValue("reference.trustedDeviceUseOriginal(redacted)")
}
func (trustedDeviceUseOriginal) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (trustedDeviceUseOriginal) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (trustedDeviceUsePhase) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "reference.trustedDeviceUsePhase(redacted)")
}
func (trustedDeviceUsePhase) LogValue() slog.Value {
	return slog.StringValue("reference.trustedDeviceUsePhase(redacted)")
}
func (trustedDeviceUsePhase) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (trustedDeviceUsePhase) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
