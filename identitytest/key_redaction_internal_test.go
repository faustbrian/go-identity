package identitytest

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
		APIKeyCreateRequest{},
		APIKeyGetRequest{},
		APIKeyListRequest{},
		APIKeyRevokeRequest{},
		APIKeyRotateRequest{},
		APIKeyUpdateRequest{},
		APIKeyVerifyRequest{},
		AdminUserBanRequest{},
		AdminUserUnbanRequest{},
		AuditExportRequest{},
		AuthFixture{},
		CapturedOTP{},
		CapturedVerification{},
		EmailAddressRemoveRequest{},
		EmailOTPChangeRequest{},
		EmailOTPLoginRequest{},
		FirstPasswordRequest{},
		IdentitytestCookieCreateRequest{},
		IdentitytestCookieHeadersRequest{},
		ImpersonationStartRequest{},
		MFARecoveryStepUpRequest{},
		MFATOTPConfirmRequest{},
		MagicLinkLoginRequest{},
		OAuthClientSecretRotationRequest{},
		OAuthDeviceBasicAuthorizationRequest{},
		OAuthDeviceBasicPollRequest{},
		OAuthDevicePollRequest{},
		OAuthDynamicRegistrationRequest{},
		OAuthFirstPasswordRequest{},
		OAuthSessionAccessExchangeRequest{},
		OAuthSessionAccessPrepareRequest{},
		OAuthUserAPIKeyExchangeRequest{},
		OAuthWorkloadExchangeRequest{},
		OrganizationAPIKeyGetRequest{},
		OrganizationAPIKeyListRequest{},
		OrganizationActiveGetRequest{},
		OrganizationActiveSetRequest{},
		OrganizationActiveTeamSetRequest{},
		OrganizationAdminTeamListRequest{},
		OrganizationCreateRequest{},
		OrganizationGetRequest{},
		OrganizationInvitationAcceptRequest{},
		OrganizationInvitationListMineRequest{},
		OrganizationListRequest{},
		OrganizationMemberAddRequest{},
		OrganizationMemberListRequest{},
		OrganizationMemberRemoveRequest{},
		OrganizationMyTeamsRequest{},
		OrganizationPermissionCheckRequest{},
		OrganizationRoleCreateRequest{},
		OrganizationRoleDeleteRequest{},
		OrganizationRoleUpdateRequest{},
		OrganizationTeamCreateRequest{},
		OrganizationTeamDeleteRequest{},
		OrganizationTeamUpdateRequest{},
		OrganizationUpdateRequest{},
		PasskeyDeleteRequest{},
		PasskeyDiscoverableLoginRequest{},
		PasskeyLoginRequest{},
		PasskeyUpdateCompleteRequest{},
		PasskeyUpdateOptionsRequest{},
		PasswordChangeRequest{},
		PasswordLoginRequest{},
		PasswordResetRequest{},
		PhoneChangeSendRequest{},
		PhoneChangeUpdateRequest{},
		PhoneOTPLoginRequest{},
		PhonePasswordLoginRequest{},
		PhonePasswordResetCompleteRequest{},
		PhonePasswordResetRequest{},
		PhoneRemovalRequest{},
		PhoneSignupRequest{},
		PhoneVerificationRequest{},
		PhoneVerificationSendRequest{},
		PrivacyExportRequest{},
		SAMLSPLogoutStartRequest{},
		SCIMGroupGetRequest{},
		SCIMGroupListRequest{},
		SCIMManagedConnectionReconcileRequest{},
		SCIMManagedConnectionUpdateRequest{},
		SCIMUserGetRequest{},
		SSOBreakGlassIssueRequest{},
		SSOProviderCredentialsRotateRequest{},
		SessionAccountSetSelectRequest{},
		SessionCookieLabelRequest{},
		SessionTransferRequest{},
		UserAnonymizationRequest{},
		UserSaveRequest{},
		UsernameRenameRequest{},
		VerifiedUserRequest{},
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
		CapturedVerification{},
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

// TestKeyHoldersRefuseJSON pins the refusals added for key holders that
// had none.
func TestKeyHoldersRefuseJSON(t *testing.T) {
	t.Parallel()
	for _, value := range []any{
		CapturedVerification{},
	} {
		if out, err := json.Marshal(value); out != nil || err == nil {
			t.Errorf("%T json.Marshal = %q, %v", value, out, err)
		}
	}
}
