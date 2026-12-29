package identitytest

import (
	"fmt"
	"github.com/faustbrian/go-identity/delivery"
	"log/slog"
)

// The types below hold key material and redact Format. Each also logs
// only that redacted form, and refuses JSON and text where it did not
// already, so no output writes its keys.

func (x APIKeyCreateRequest) LogValue() slog.Value   { return slog.StringValue(fmt.Sprint(x)) }
func (x APIKeyGetRequest) LogValue() slog.Value      { return slog.StringValue(fmt.Sprint(x)) }
func (x APIKeyListRequest) LogValue() slog.Value     { return slog.StringValue(fmt.Sprint(x)) }
func (x APIKeyRevokeRequest) LogValue() slog.Value   { return slog.StringValue(fmt.Sprint(x)) }
func (x APIKeyRotateRequest) LogValue() slog.Value   { return slog.StringValue(fmt.Sprint(x)) }
func (x APIKeyUpdateRequest) LogValue() slog.Value   { return slog.StringValue(fmt.Sprint(x)) }
func (x APIKeyVerifyRequest) LogValue() slog.Value   { return slog.StringValue(fmt.Sprint(x)) }
func (x AdminUserBanRequest) LogValue() slog.Value   { return slog.StringValue(fmt.Sprint(x)) }
func (x AdminUserUnbanRequest) LogValue() slog.Value { return slog.StringValue(fmt.Sprint(x)) }
func (x AuditExportRequest) LogValue() slog.Value    { return slog.StringValue(fmt.Sprint(x)) }
func (x AuthFixture) LogValue() slog.Value           { return slog.StringValue(fmt.Sprint(x)) }
func (x CapturedOTP) LogValue() slog.Value           { return slog.StringValue(fmt.Sprint(x)) }
func (x CapturedVerification) LogValue() slog.Value  { return slog.StringValue(fmt.Sprint(x)) }
func (CapturedVerification) MarshalJSON() ([]byte, error) {
	return nil, delivery.ErrSerializationForbidden
}
func (x CapturedVerification) MarshalText() ([]byte, error) { return x.MarshalJSON() }
func (x EmailAddressRemoveRequest) LogValue() slog.Value    { return slog.StringValue(fmt.Sprint(x)) }
func (x EmailOTPChangeRequest) LogValue() slog.Value        { return slog.StringValue(fmt.Sprint(x)) }
func (x EmailOTPLoginRequest) LogValue() slog.Value         { return slog.StringValue(fmt.Sprint(x)) }
func (x FirstPasswordRequest) LogValue() slog.Value         { return slog.StringValue(fmt.Sprint(x)) }
func (x IdentitytestCookieCreateRequest) LogValue() slog.Value {
	return slog.StringValue(fmt.Sprint(x))
}
func (x IdentitytestCookieHeadersRequest) LogValue() slog.Value {
	return slog.StringValue(fmt.Sprint(x))
}
func (x ImpersonationStartRequest) LogValue() slog.Value { return slog.StringValue(fmt.Sprint(x)) }
func (x MFARecoveryStepUpRequest) LogValue() slog.Value  { return slog.StringValue(fmt.Sprint(x)) }
func (x MFATOTPConfirmRequest) LogValue() slog.Value     { return slog.StringValue(fmt.Sprint(x)) }
func (x MagicLinkLoginRequest) LogValue() slog.Value     { return slog.StringValue(fmt.Sprint(x)) }
func (x OAuthClientSecretRotationRequest) LogValue() slog.Value {
	return slog.StringValue(fmt.Sprint(x))
}
func (x OAuthDeviceBasicAuthorizationRequest) LogValue() slog.Value {
	return slog.StringValue(fmt.Sprint(x))
}
func (x OAuthDeviceBasicPollRequest) LogValue() slog.Value { return slog.StringValue(fmt.Sprint(x)) }
func (x OAuthDevicePollRequest) LogValue() slog.Value      { return slog.StringValue(fmt.Sprint(x)) }
func (x OAuthDynamicRegistrationRequest) LogValue() slog.Value {
	return slog.StringValue(fmt.Sprint(x))
}
func (x OAuthFirstPasswordRequest) LogValue() slog.Value { return slog.StringValue(fmt.Sprint(x)) }
func (x OAuthSessionAccessExchangeRequest) LogValue() slog.Value {
	return slog.StringValue(fmt.Sprint(x))
}
func (x OAuthSessionAccessPrepareRequest) LogValue() slog.Value {
	return slog.StringValue(fmt.Sprint(x))
}
func (x OAuthUserAPIKeyExchangeRequest) LogValue() slog.Value { return slog.StringValue(fmt.Sprint(x)) }
func (x OAuthWorkloadExchangeRequest) LogValue() slog.Value   { return slog.StringValue(fmt.Sprint(x)) }
func (x OrganizationAPIKeyGetRequest) LogValue() slog.Value   { return slog.StringValue(fmt.Sprint(x)) }
func (x OrganizationAPIKeyListRequest) LogValue() slog.Value  { return slog.StringValue(fmt.Sprint(x)) }
func (x OrganizationActiveGetRequest) LogValue() slog.Value   { return slog.StringValue(fmt.Sprint(x)) }
func (x OrganizationActiveSetRequest) LogValue() slog.Value   { return slog.StringValue(fmt.Sprint(x)) }
func (x OrganizationActiveTeamSetRequest) LogValue() slog.Value {
	return slog.StringValue(fmt.Sprint(x))
}
func (x OrganizationAdminTeamListRequest) LogValue() slog.Value {
	return slog.StringValue(fmt.Sprint(x))
}
func (x OrganizationCreateRequest) LogValue() slog.Value { return slog.StringValue(fmt.Sprint(x)) }
func (x OrganizationGetRequest) LogValue() slog.Value    { return slog.StringValue(fmt.Sprint(x)) }
func (x OrganizationInvitationAcceptRequest) LogValue() slog.Value {
	return slog.StringValue(fmt.Sprint(x))
}
func (x OrganizationInvitationListMineRequest) LogValue() slog.Value {
	return slog.StringValue(fmt.Sprint(x))
}
func (x OrganizationListRequest) LogValue() slog.Value       { return slog.StringValue(fmt.Sprint(x)) }
func (x OrganizationMemberAddRequest) LogValue() slog.Value  { return slog.StringValue(fmt.Sprint(x)) }
func (x OrganizationMemberListRequest) LogValue() slog.Value { return slog.StringValue(fmt.Sprint(x)) }
func (x OrganizationMemberRemoveRequest) LogValue() slog.Value {
	return slog.StringValue(fmt.Sprint(x))
}
func (x OrganizationMyTeamsRequest) LogValue() slog.Value { return slog.StringValue(fmt.Sprint(x)) }
func (x OrganizationPermissionCheckRequest) LogValue() slog.Value {
	return slog.StringValue(fmt.Sprint(x))
}
func (x OrganizationRoleCreateRequest) LogValue() slog.Value { return slog.StringValue(fmt.Sprint(x)) }
func (x OrganizationRoleDeleteRequest) LogValue() slog.Value { return slog.StringValue(fmt.Sprint(x)) }
func (x OrganizationRoleUpdateRequest) LogValue() slog.Value { return slog.StringValue(fmt.Sprint(x)) }
func (x OrganizationTeamCreateRequest) LogValue() slog.Value { return slog.StringValue(fmt.Sprint(x)) }
func (x OrganizationTeamDeleteRequest) LogValue() slog.Value { return slog.StringValue(fmt.Sprint(x)) }
func (x OrganizationTeamUpdateRequest) LogValue() slog.Value { return slog.StringValue(fmt.Sprint(x)) }
func (x OrganizationUpdateRequest) LogValue() slog.Value     { return slog.StringValue(fmt.Sprint(x)) }
func (x PasskeyDeleteRequest) LogValue() slog.Value          { return slog.StringValue(fmt.Sprint(x)) }
func (x PasskeyDiscoverableLoginRequest) LogValue() slog.Value {
	return slog.StringValue(fmt.Sprint(x))
}
func (x PasskeyLoginRequest) LogValue() slog.Value          { return slog.StringValue(fmt.Sprint(x)) }
func (x PasskeyUpdateCompleteRequest) LogValue() slog.Value { return slog.StringValue(fmt.Sprint(x)) }
func (x PasskeyUpdateOptionsRequest) LogValue() slog.Value  { return slog.StringValue(fmt.Sprint(x)) }
func (x PasswordChangeRequest) LogValue() slog.Value        { return slog.StringValue(fmt.Sprint(x)) }
func (x PasswordLoginRequest) LogValue() slog.Value         { return slog.StringValue(fmt.Sprint(x)) }
func (x PasswordResetRequest) LogValue() slog.Value         { return slog.StringValue(fmt.Sprint(x)) }
func (x PhoneChangeSendRequest) LogValue() slog.Value       { return slog.StringValue(fmt.Sprint(x)) }
func (x PhoneChangeUpdateRequest) LogValue() slog.Value     { return slog.StringValue(fmt.Sprint(x)) }
func (x PhoneOTPLoginRequest) LogValue() slog.Value         { return slog.StringValue(fmt.Sprint(x)) }
func (x PhonePasswordLoginRequest) LogValue() slog.Value    { return slog.StringValue(fmt.Sprint(x)) }
func (x PhonePasswordResetCompleteRequest) LogValue() slog.Value {
	return slog.StringValue(fmt.Sprint(x))
}
func (x PhonePasswordResetRequest) LogValue() slog.Value    { return slog.StringValue(fmt.Sprint(x)) }
func (x PhoneRemovalRequest) LogValue() slog.Value          { return slog.StringValue(fmt.Sprint(x)) }
func (x PhoneSignupRequest) LogValue() slog.Value           { return slog.StringValue(fmt.Sprint(x)) }
func (x PhoneVerificationRequest) LogValue() slog.Value     { return slog.StringValue(fmt.Sprint(x)) }
func (x PhoneVerificationSendRequest) LogValue() slog.Value { return slog.StringValue(fmt.Sprint(x)) }
func (x PrivacyExportRequest) LogValue() slog.Value         { return slog.StringValue(fmt.Sprint(x)) }
func (x SAMLSPLogoutStartRequest) LogValue() slog.Value     { return slog.StringValue(fmt.Sprint(x)) }
func (x SCIMGroupGetRequest) LogValue() slog.Value          { return slog.StringValue(fmt.Sprint(x)) }
func (x SCIMGroupListRequest) LogValue() slog.Value         { return slog.StringValue(fmt.Sprint(x)) }
func (x SCIMManagedConnectionReconcileRequest) LogValue() slog.Value {
	return slog.StringValue(fmt.Sprint(x))
}
func (x SCIMManagedConnectionUpdateRequest) LogValue() slog.Value {
	return slog.StringValue(fmt.Sprint(x))
}
func (x SCIMUserGetRequest) LogValue() slog.Value        { return slog.StringValue(fmt.Sprint(x)) }
func (x SSOBreakGlassIssueRequest) LogValue() slog.Value { return slog.StringValue(fmt.Sprint(x)) }
func (x SSOProviderCredentialsRotateRequest) LogValue() slog.Value {
	return slog.StringValue(fmt.Sprint(x))
}
func (x SessionAccountSetSelectRequest) LogValue() slog.Value { return slog.StringValue(fmt.Sprint(x)) }
func (x SessionCookieLabelRequest) LogValue() slog.Value      { return slog.StringValue(fmt.Sprint(x)) }
func (x SessionTransferRequest) LogValue() slog.Value         { return slog.StringValue(fmt.Sprint(x)) }
func (x UserAnonymizationRequest) LogValue() slog.Value       { return slog.StringValue(fmt.Sprint(x)) }
func (x UserSaveRequest) LogValue() slog.Value                { return slog.StringValue(fmt.Sprint(x)) }
func (x UsernameRenameRequest) LogValue() slog.Value          { return slog.StringValue(fmt.Sprint(x)) }
func (x VerifiedUserRequest) LogValue() slog.Value            { return slog.StringValue(fmt.Sprint(x)) }
