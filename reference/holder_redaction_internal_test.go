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

	"github.com/faustbrian/go-identity/session"
)

// TestHoldersRedactEveryOutput pins that each holder of key material prints,
// logs and encodes only its redacted name.
func TestHoldersRedactEveryOutput(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		value any
		want  string
	}{
		{HTTPAdminAuthorizationConfiguration{}, "reference.HTTPAdminAuthorizationConfiguration(redacted)"},
		{UserStatusAdministrationConfiguration{}, "reference.UserStatusAdministrationConfiguration(redacted)"},
		{SecurityKeyStepUpConfiguration{}, "reference.SecurityKeyStepUpConfiguration(redacted)"},
		{SecurityKeyStepUpRetention{}, "reference.SecurityKeyStepUpRetention(redacted)"},
		{HTTPMFASecurityKeyStepUpConfiguration{}, "reference.HTTPMFASecurityKeyStepUpConfiguration(redacted)"},
		{&adminAuthorizationState{}, "reference.adminAuthorizationState(redacted)"},
		{anonymousHTTPState{}, "reference.anonymousHTTPState(redacted)"},
		{apiKeyHTTPState{}, "reference.apiKeyHTTPState(redacted)"},
		{auditExportService{}, "reference.auditExportService(redacted)"},
		{directoryProviderSourceAdoptionState{}, "reference.directoryProviderSourceAdoptionState(redacted)"},
		{directorySyncState{}, "reference.directorySyncState(redacted)"},
		{magicLinkHTTPState{}, "reference.magicLinkHTTPState(redacted)"},
		{magicLinkTOTPState{}, "reference.magicLinkTOTPState(redacted)"},
		{managedSCIMUsersState{}, "reference.managedSCIMUsersState(redacted)"},
		{mfaActiveStepUpHTTPState{}, "reference.mfaActiveStepUpHTTPState(redacted)"},
		{mfaDisableHTTPState{}, "reference.mfaDisableHTTPState(redacted)"},
		{mfaEnrollmentHTTPState{}, "reference.mfaEnrollmentHTTPState(redacted)"},
		{mfaFactorUpdateHTTPState{}, "reference.mfaFactorUpdateHTTPState(redacted)"},
		{mfaHTTPState{}, "reference.mfaHTTPState(redacted)"},
		{mfaOTPActiveStepUpHTTPState{}, "reference.mfaOTPActiveStepUpHTTPState(redacted)"},
		{mfaSecurityKeyStepUpHTTPState{}, "reference.mfaSecurityKeyStepUpHTTPState(redacted)"},
		{mfaRecoveryRegenerationHTTPState{}, "reference.mfaRecoveryRegenerationHTTPState(redacted)"},
		{mfaTrustedDeviceRevokeHTTPState{}, "reference.mfaTrustedDeviceRevokeHTTPState(redacted)"},
		{organizationDeletionDelivery{}, "reference.organizationDeletionDelivery(redacted)"},
		{organizationDeletionOAuth{}, "reference.organizationDeletionOAuth(redacted)"},
		{&organizationDeletionState{}, "reference.organizationDeletionState(redacted)"},
		{organizationHTTPState{}, "reference.organizationHTTPState(redacted)"},
		{passkeyHTTPState{}, "reference.passkeyHTTPState(redacted)"},
		{passwordChangeHTTPState{}, "reference.passwordChangeHTTPState(redacted)"},
		{passwordOTPSendState{}, "reference.passwordOTPSendState(redacted)"},
		{passwordResetHTTPState{}, "reference.passwordResetHTTPState(redacted)"},
		{passwordVerificationHTTPState{}, "reference.passwordVerificationHTTPState(redacted)"},
		{phoneSigninState{}, "reference.phoneSigninState(redacted)"},
		{registrationVerificationHTTPState{}, "reference.registrationVerificationHTTPState(redacted)"},
		{scimBulkState{}, "reference.scimBulkState(redacted)"},
		{sessionState{}, "reference.sessionState(redacted)"},
		{ssoBreakGlassConsumeState{}, "reference.ssoBreakGlassConsumeState(redacted)"},
		{ssoBreakGlassIssueState{}, "reference.ssoBreakGlassIssueState(redacted)"},
		{ssoDomainVerificationState{}, "reference.ssoDomainVerificationState(redacted)"},
		{ssoEnforcementUpdateState{}, "reference.ssoEnforcementUpdateState(redacted)"},
		{ssoProviderCredentialsState{}, "reference.ssoProviderCredentialsState(redacted)"},
		{ssoProviderDeletionAuditState{}, "reference.ssoProviderDeletionAuditState(redacted)"},
		{ssoProviderDeletionAuthorizationCacheState{}, "reference.ssoProviderDeletionAuthorizationCacheState(redacted)"},
		{ssoProviderDeletionAuthorizationState{}, "reference.ssoProviderDeletionAuthorizationState(redacted)"},
		{ssoProviderDeletionOIDCCredentialState{}, "reference.ssoProviderDeletionOIDCCredentialState(redacted)"},
		{ssoProviderDeletionOrganizationState{}, "reference.ssoProviderDeletionOrganizationState(redacted)"},
		{ssoProviderDeletionSCIMState{}, "reference.ssoProviderDeletionSCIMState(redacted)"},
		{ssoProviderDeletionSessionState{}, "reference.ssoProviderDeletionSessionState(redacted)"},
		{ssoProviderDeletionState{}, "reference.ssoProviderDeletionState(redacted)"},
		{ssoProviderDisableState{}, "reference.ssoProviderDisableState(redacted)"},
		{ssoProviderEnableState{}, "reference.ssoProviderEnableState(redacted)"},
		{ssoProviderInventoryState{}, "reference.ssoProviderInventoryState(redacted)"},
		{ssoProviderRegisterOIDCState{}, "reference.ssoProviderRegisterOIDCState(redacted)"},
		{ssoProviderRegisterSAMLState{}, "reference.ssoProviderRegisterSAMLState(redacted)"},
		{ssoProviderUpdateState{}, "reference.ssoProviderUpdateState(redacted)"},
		{&storeState{}, "reference.storeState(redacted)"},
		{userStatusAdministrationState{}, "reference.userStatusAdministrationState(redacted)"},
		{usernameState{}, "reference.usernameState(redacted)"},
		{&auditInvestigation{}, "reference.auditInvestigation(redacted)"},
		{emailOTPResetState{}, "reference.emailOTPResetState(redacted)"},
		{passkeyKeyedOptionsInput{}, "reference.passkeyKeyedOptionsInput(redacted)"},
		{magicTOTPInput{}, "reference.magicTOTPInput(redacted)"},
		{nativeMFAOriginalInput{}, "reference.nativeMFAOriginalInput(redacted)"},
		{passwordOTPCompletionPhase{}, "reference.passwordOTPCompletionPhase(redacted)"},
		{passwordOTPSendOutput{}, "reference.passwordOTPSendOutput(redacted)"},
		{passwordOTPSendPhase{}, "reference.passwordOTPSendPhase(redacted)"},
		{providerAccessTokenHTTPRate{}, "reference.providerAccessTokenHTTPRate(redacted)"},
		{trustedDeviceUseOriginal{}, "reference.trustedDeviceUseOriginal(redacted)"},
		{trustedDeviceUsePhase{}, "reference.trustedDeviceUsePhase(redacted)"},
	} {
		t.Run(tc.want, func(t *testing.T) {
			t.Parallel()
			assertHolderRedacted(t, tc.value, tc.want)
		})
	}
}

func assertHolderRedacted(t *testing.T, value any, want string) {
	t.Helper()
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%d"} {
		if got := fmt.Sprintf(verb, value); got != want {
			t.Errorf("Sprintf(%s) = %q, want %q", verb, got, want)
		}
	}
	var text, structured bytes.Buffer
	slog.New(slog.NewTextHandler(&text, nil)).Info("m", "v", value)
	slog.New(slog.NewJSONHandler(&structured, nil)).Info("m", "v", value)
	if !strings.Contains(text.String(), "v="+want) || !strings.Contains(structured.String(), `"v":"`+want+`"`) {
		t.Errorf("slog text %q, json %q, want %q", text.String(), structured.String(), want)
	}
	if out, err := json.Marshal(value); out != nil || !errors.Is(err, session.ErrSecretSerialization) {
		t.Errorf("json.Marshal = %q, %v", out, err)
	}
	marshaler, ok := value.(encoding.TextMarshaler)
	if !ok {
		t.Errorf("%T has no MarshalText", value)
		return
	}
	if out, err := marshaler.MarshalText(); out != nil || !errors.Is(err, session.ErrSecretSerialization) {
		t.Errorf("MarshalText = %q, %v", out, err)
	}
}
