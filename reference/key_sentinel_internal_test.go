package reference

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"log/slog"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"unsafe"
)

// sentinelKey is planted in every key-named field; no output may show it.
const sentinelKey = "kS3NT1N3Lk-0123456789abcdef"

// sentinelProbe is the shortest planted prefix every form below is built
// from, so a short byte array that holds only a prefix is checked too.
const sentinelProbe = 9

var sentinelKeyName = regexp.MustCompile(`(?i)(key|keys|secret|secrets|pepper|peppers|hmac|salt|token|tokens|material|credential|credentials|password|passwords|passphrase|seed|bearer|otp|code|codes)$`)

// TestKeyFieldsNeverPrint plants a sentinel in every key-named byte or
// string field of each key holder, unexported ones included, and requires
// that no fmt verb, LogValue or slog handler output shows it in any
// encoding.
func TestKeyFieldsNeverPrint(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		holder  any
		byValue bool
	}{
		{&APIKeyConfiguration{}, true},
		{&APIKeyService{}, true},
		{&AdminAuthorizationConfiguration{}, true},
		{&AdminMFARecoveryIssueConfiguration{}, true},
		{&AdminPasswordSetConfiguration{}, true},
		{&AdminPrivacyArchiveHoldRequest{}, true},
		{&AdminUserAnonymizeSession{}, true},
		{&AdminUserStatusRequest{}, true},
		{&AnonymousConfiguration{}, true},
		{&AnonymousService{}, false},
		{&AnonymousSigninCaptchaConfiguration{}, true},
		{&AnonymousUpgradeConfiguration{}, true},
		{&AuditExportConfiguration{}, true},
		{&AuditInvestigationConfiguration{}, true},
		{&AuditInvestigator{}, true},
		{&AuditLegalHoldAdministrationConfiguration{}, true},
		{&AuditLegalHoldRequest{}, true},
		{&AuditRetentionPolicyUpdateRequest{}, true},
		{&CanonicalSessionCacheService{}, false},
		{&CanonicalSessionFamilyCacheService{}, false},
		{&DeliveryConfiguration{}, true},
		{&DirectoryGroupApplyService{}, true},
		{&DirectoryGroupInventoryDriftPageCustody{}, true},
		{&DirectoryGroupRoleApplyService{}, true},
		{&DirectoryGroupSourceConfiguration{}, true},
		{&DirectoryMixedApplyService{}, true},
		{&DirectoryProviderSourceAdoptionService{}, true},
		{&DirectorySyncHTTPRateConfiguration{}, true},
		{&DirectoryUserApplyService{}, true},
		{&DirectoryUserInventoryDriftPageCustody{}, true},
		{&DirectoryUserSourceConfiguration{}, true},
		{&DurableAdmissionConfiguration{}, true},
		{&EmailAddressService{}, true},
		{&EmailConfiguration{}, true},
		{&EmailDeletionCheckpointWorker{}, false},
		{&EmailLifecycleCheckpointWorker{}, false},
		{&EmailManagementConfiguration{}, true},
		{&EmailOTPChangeConfiguration{}, true},
		{&EmailOTPChangeService{}, false},
		{&EmailOTPResetConfiguration{}, true},
		{&EmailOTPVerificationConfiguration{}, true},
		{&EmailRemovalConfiguration{}, true},
		{&EmailRemovalService{}, true},
		{&EnterpriseOAuth2Configuration{}, true},
		{&EnterpriseOAuth2JITConfiguration{}, true},
		{&EnterpriseOIDCConfiguration{}, true},
		{&EnterpriseOIDCJITConfiguration{}, true},
		{&EnterpriseSAMLConfiguration{}, true},
		{&EnterpriseSAMLIDPConfiguration{}, true},
		{&EnterpriseSAMLJITConfiguration{}, true},
		{&EnterpriseSAMLLogoutConfiguration{}, true},
		{&EnterpriseSAMLMetadataRefresh{}, true},
		{&FeatureSet{}, true},
		{&FirstPasswordConfiguration{}, true},
		{&FirstPasswordService{}, false},
		{&HIBPCacheScreening{}, true},
		{&HIBPConfigurationScreening{}, true},
		{&HIBPCurrentPolicyScreening{}, true},
		{&HTTPAPIKeyConfiguration{}, true},
		{&HTTPAPIKeyDeleteExpiredConfiguration{}, true},
		{&HTTPAdminAuthorizationConfiguration{}, true},
		{&HTTPAdminMFARecoveryIssueConfiguration{}, true},
		{&HTTPAdminMFAResetConfiguration{}, true},
		{&HTTPAdminPasswordSetConfiguration{}, true},
		{&HTTPAdminSessionListConfiguration{}, true},
		{&HTTPAdminSessionRevokeAllConfiguration{}, true},
		{&HTTPAdminSessionRevokeConfiguration{}, true},
		{&HTTPAnonymousConfiguration{}, true},
		{&HTTPAuditExportConfiguration{}, true},
		{&HTTPAuditGetConfiguration{}, true},
		{&HTTPAuditLegalHoldConfiguration{}, true},
		{&HTTPAuditListConfiguration{}, true},
		{&HTTPAuditRetentionPolicyUpdateConfiguration{}, true},
		{&HTTPAuditSearchConfiguration{}, true},
		{&HTTPEmailOTPChangeConfiguration{}, true},
		{&HTTPEmailOTPVerificationConfiguration{}, true},
		{&HTTPFirstPasswordConfiguration{}, true},
		{&HTTPImpersonationApprovalConfiguration{}, true},
		{&HTTPImpersonationConfiguration{}, true},
		{&HTTPImpersonationDenialConfiguration{}, true},
		{&HTTPImpersonationDirectConfiguration{}, true},
		{&HTTPImpersonationQuorumConfiguration{}, true},
		{&HTTPImpersonationRequestConfiguration{}, true},
		{&HTTPImpersonationRevocationConfiguration{}, true},
		{&HTTPMFAActiveStepUpConfiguration{}, true},
		{&HTTPMFAConfiguration{}, true},
		{&HTTPMFADisableConfiguration{}, true},
		{&HTTPMFAEnrollmentConfiguration{}, true},
		{&HTTPMFAFactorUpdateConfiguration{}, true},
		{&HTTPMFAOTPActiveStepUpConfiguration{}, true},
		{&HTTPMFARecoveryRegenerationConfiguration{}, true},
		{&HTTPMFASecurityKeyStepUpConfiguration{}, true},
		{&HTTPMFATrustedDeviceRevokeConfiguration{}, true},
		{&HTTPMagicLinkConfiguration{}, true},
		{&HTTPManagedSCIMConnectionReconcileConfiguration{}, true},
		{&HTTPManagedSCIMCreateConfiguration{}, true},
		{&HTTPManagedSCIMGroupsCreateConfiguration{}, true},
		{&HTTPManagedSCIMGroupsDeleteConfiguration{}, true},
		{&HTTPManagedSCIMGroupsPatchConfiguration{}, true},
		{&HTTPManagedSCIMGroupsReadConfiguration{}, true},
		{&HTTPManagedSCIMGroupsReplaceConfiguration{}, true},
		{&HTTPManagedSCIMGroupsSearchConfiguration{}, true},
		{&HTTPManagedSCIMReadConfiguration{}, true},
		{&HTTPManagedSCIMRootSearchConfiguration{}, true},
		{&HTTPManagedSCIMUsersCreateConfiguration{}, true},
		{&HTTPManagedSCIMUsersDeleteConfiguration{}, true},
		{&HTTPManagedSCIMUsersGetConfiguration{}, true},
		{&HTTPManagedSCIMUsersListConfiguration{}, true},
		{&HTTPManagedSCIMUsersPatchConfiguration{}, true},
		{&HTTPManagedSCIMUsersReplaceConfiguration{}, true},
		{&HTTPManagedSCIMUsersSearchConfiguration{}, true},
		{&HTTPOAuthFirstPasswordConfiguration{}, true},
		{&HTTPOrganizationConfiguration{}, true},
		{&HTTPPasswordProtectionConfiguration{}, true},
		{&HTTPPasswordResetConfiguration{}, true},
		{&HTTPPhoneChangeConfiguration{}, true},
		{&HTTPPhoneVerificationConfiguration{}, true},
		{&HTTPPreAuthConfiguration{}, true},
		{&HTTPPrivacyArchiveHoldConfiguration{}, true},
		{&HTTPRateConfiguration{}, true},
		{&HTTPRegistrationVerificationConfiguration{}, true},
		{&HTTPSSOBreakGlassConsumeConfiguration{}, true},
		{&HTTPSSOBreakGlassIssueConfiguration{}, true},
		{&HTTPSSODomainVerificationConfiguration{}, true},
		{&HTTPSSOEnforcementUpdateConfiguration{}, true},
		{&HTTPSSOProviderCredentialsConfiguration{}, true},
		{&HTTPSSOProviderDeletionConfiguration{}, true},
		{&HTTPSSOProviderDisableConfiguration{}, true},
		{&HTTPSSOProviderEnableConfiguration{}, true},
		{&HTTPSSOProviderRegisterOAuthConfiguration{}, true},
		{&HTTPSSOProviderRegisterOIDCConfiguration{}, true},
		{&HTTPSSOProviderRegisterSAMLConfiguration{}, true},
		{&HTTPSSOProviderUpdateConfiguration{}, true},
		{&HTTPSecurityKeyEnrollmentConfiguration{}, true},
		{&HTTPSessionBearerIssuanceConfiguration{}, true},
		{&HTTPSessionConfiguration{}, true},
		{&HTTPSessionLabelUpdateConfiguration{}, true},
		{&HTTPSessionTransferConfiguration{}, true},
		{&HTTPUserAnonymizationConfiguration{}, true},
		{&HTTPUserStatusAdministrationConfiguration{}, true},
		{&HTTPUsernameConfiguration{}, true},
		{&ImpersonationConfiguration{}, true},
		{&ImpersonationInventoryConfiguration{}, true},
		{&ImpersonationTypedConfiguration{}, true},
		{&LocalePreferenceService{}, true},
		{&MFAEnrollmentConfiguration{}, true},
		{&MFAOTPActiveStepUpConfiguration{}, true},
		{&MFAOTPEnrollmentConfiguration{}, true},
		{&MFATrustedDeviceUseRequest{}, true},
		{&MFATrustedDeviceUseResult{}, true},
		{&MagicLinkConfiguration{}, true},
		{&MagicLinkRequestCaptchaConfiguration{}, true},
		{&MagicLinkTOTPCompletionConfig{}, true},
		{&MagicLinkTOTPConfiguration{}, true},
		{&ManagedCaptchaConfiguration{}, true},
		{&ManagedCaptchaConfigurationControls{}, true},
		{&ManagedCaptchaConfigurationMigrationSource{}, true},
		{&ManagedEmailService{}, true},
		{&ManagedHIBPLifecycle{}, true},
		{&ManagedHIBPLifecycleControls{}, true},
		{&ManagedSCIMConnectionConfiguration{}, true},
		{&ManagedSCIMConnectionCookieBinding{}, true},
		{&ManagedSCIMCreateAdminConfiguration{}, true},
		{&MigrationApplyPolicy{}, true},
		{&OAuthAuthorizationPreloginService{}, false},
		{&OAuthConfidentialOIDCConfiguration{}, true},
		{&OAuthDeviceConfiguration{}, true},
		{&OAuthDeviceConsentBoundSessions{}, true},
		{&OAuthDeviceSubjectBoundSessions{}, true},
		{&OAuthDynamicRegistrationConfiguration{}, true},
		{&OAuthFirstPasswordConfiguration{}, true},
		{&OAuthFirstPasswordService{}, false},
		{&OAuthMembershipSessionAccessConfiguration{}, true},
		{&OAuthOIDCClientCreateConfiguration{}, true},
		{&OAuthOIDCClientMutationsConfiguration{}, true},
		{&OAuthOrganizationAPIKeyExchangeConfiguration{}, true},
		{&OAuthProxyGlobalCompromise{}, false},
		{&OAuthProxyMaintenance{}, false},
		{&OAuthProxyMaintenanceConfiguration{}, true},
		{&OAuthProxyPreviewStartRequest{}, true},
		{&OAuthProxyProduction{}, false},
		{&OAuthProxyProductionConfiguration{}, true},
		{&OAuthPublicOIDCConfiguration{}, true},
		{&OAuthSessionAccessConfiguration{}, true},
		{&OAuthUserAPIKeyExchangeConfiguration{}, true},
		{&OAuthWorkloadConfiguration{}, true},
		{&OAuthWorkloadService{}, true},
		{&OTPSendCaptchaConfiguration{}, true},
		{&OTPSendConfiguration{}, true},
		{&OTPSigninCaptchaConfiguration{}, true},
		{&OneTapConfiguration{}, true},
		{&OrganizationActiveRoleDisplayReader{}, true},
		{&OrganizationConfiguration{}, true},
		{&OrganizationDeletionConfiguration{}, true},
		{&OrganizationFieldsService{}, true},
		{&OrganizationInvitationConfiguration{}, true},
		{&OrganizationInvitationService{}, true},
		{&OrganizationLifecycleConfiguration{}, true},
		{&OrganizationRecipientInvitationDetailReader{}, true},
		{&OrganizationService{}, true},
		{&OrganizationTeamFieldsService{}, true},
		{&PasskeyConfiguration{}, true},
		{&PasskeyDeletionConfiguration{}, true},
		{&PasskeyManagementConfiguration{}, true},
		{&PasskeyService{}, true},
		{&PasskeySessionDeletionService{}, true},
		{&PasskeySessionEnrollmentService{}, true},
		{&PasskeySessionManagementService{}, true},
		{&PasskeySigninCaptchaConfiguration{}, true},
		{&PasskeySignupConfiguration{}, true},
		{&PasskeyTOTPConfiguration{}, true},
		{&PasswordChangeConfiguration{}, true},
		{&PasswordCompromiseService{}, false},
		{&PasswordOTPConfiguration{}, true},
		{&PasswordOTPLoginCompletionConfig{}, true},
		{&PasswordOTPLoginSendConfig{}, true},
		{&PasswordRecoveryConfiguration{}, true},
		{&PasswordResetCaptchaConfiguration{}, true},
		{&PasswordResetConfiguration{}, true},
		{&PasswordSigninCaptchaConfiguration{}, true},
		{&PasswordSigninConfiguration{}, true},
		{&PasswordSignupCaptchaConfiguration{}, true},
		{&PasswordSignupConfiguration{}, true},
		{&PasswordTOTPConfiguration{}, true},
		{&PasswordTrustedDeviceUseConfiguration{}, true},
		{&PasswordVerificationConfiguration{}, true},
		{&PhoneChangeConfiguration{}, true},
		{&PhoneConfiguration{}, true},
		{&PhoneIssuanceConfiguration{}, true},
		{&PhoneLifecycleCheckpointWorker{}, false},
		{&PhoneOTPSigninCaptchaConfiguration{}, true},
		{&PhoneOTPSigninConfiguration{}, true},
		{&PhoneOTPTOTPConfiguration{}, true},
		{&PhonePasswordResetConfiguration{}, true},
		{&PhoneRemovalConfiguration{}, true},
		{&PhoneSigninConfiguration{}, true},
		{&PhoneSignupConfiguration{}, true},
		{&PhoneTOTPConfiguration{}, true},
		{&PrivacyArchiveHoldAdministrationConfiguration{}, true},
		{&ProviderDiscoveryConfiguration{}, true},
		{&ProviderSet{}, true},
		{&ReferenceDependencies{}, true},
		{&RiskGlobalCascade{}, false},
		{&SCIMBulkConfiguration{}, true},
		{&SCIMConnectionDeletionFinalizationConfiguration{}, true},
		{&SCIMConnectionDeletionFinalizationService{}, true},
		{&SSOBreakGlassBeginResult{}, true},
		{&SSOBreakGlassConsumeConfiguration{}, true},
		{&SSOBreakGlassConsumeResult{}, true},
		{&SSOBreakGlassConsumeService{}, false},
		{&SSOBreakGlassIssueConfiguration{}, true},
		{&SSODomainVerificationConfiguration{}, true},
		{&SSODomainVerificationService{}, true},
		{&SSOEnforcementUpdateConfiguration{}, true},
		{&SSOProviderDeletionAuditConfiguration{}, true},
		{&SSOProviderDeletionAuditRequest{}, true},
		{&SSOProviderDeletionAuditService{}, false},
		{&SSOProviderDeletionAuthorizationCacheConfiguration{}, true},
		{&SSOProviderDeletionAuthorizationCacheService{}, false},
		{&SSOProviderDeletionAuthorizationConfiguration{}, true},
		{&SSOProviderDeletionAuthorizationScope{}, true},
		{&SSOProviderDeletionAuthorizationService{}, false},
		{&SSOProviderDeletionConfiguration{}, true},
		{&SSOProviderDeletionFinalizationService{}, false},
		{&SSOProviderDeletionOIDCCredentialConfiguration{}, true},
		{&SSOProviderDeletionOIDCCredentialScope{}, true},
		{&SSOProviderDeletionOIDCCredentialService{}, false},
		{&SSOProviderDeletionOrganizationConfiguration{}, true},
		{&SSOProviderDeletionOrganizationScope{}, true},
		{&SSOProviderDeletionOrganizationService{}, false},
		{&SSOProviderDeletionSCIMConfiguration{}, true},
		{&SSOProviderDeletionSCIMOrganizationConfiguration{}, true},
		{&SSOProviderDeletionSCIMOrganizationService{}, false},
		{&SSOProviderDeletionSCIMScope{}, true},
		{&SSOProviderDeletionSCIMService{}, false},
		{&SSOProviderDeletionSessionCacheService{}, false},
		{&SSOProviderDeletionSessionScope{}, true},
		{&SSOProviderDeletionSessionService{}, false},
		{&SecurityKeyAssertionConfiguration{}, true},
		{&SecurityKeyConfiguration{}, true},
		{&SecurityKeyEnrollmentConfiguration{}, true},
		{&SecurityKeyStepUpConfiguration{}, true},
		{&SecurityKeyStepUpRetention{}, true},
		{&SelfDeletionConfiguration{}, true},
		{&Server{}, true},
		{&SessionCacheConfiguration{}, true},
		{&SessionConfiguration{}, true},
		{&SocialOAuthConfiguration{}, true},
		{&SocialOAuthMFAConfiguration{}, true},
		{&SocialOAuthSigninConfiguration{}, true},
		{&SocialOAuthSignupConfiguration{}, true},
		{&StoreConfiguration{}, true},
		{&StoreSet{}, true},
		{&UserAnonymizationSettlementWorker{}, false},
		{&UserStatusAdministrationConfiguration{}, true},
		{&UsernameConfiguration{}, true},
		{&UsernameRenameConfiguration{}, true},
		{&UsernameTOTPConfiguration{}, true},
		{&VelocityStoreConfiguration{}, true},
		{&VerificationTOTPConfiguration{}, true},
		{&WorkerSet{}, true},
		{&adminAuthorizationState{}, false},
		{&anonymousHTTPState{}, true},
		{&apiKeyHTTPState{}, true},
		{&auditExportService{}, true},
		{&auditInvestigation{}, false},
		{&directoryProviderSourceAdoptionState{}, true},
		{&directorySyncState{}, true},
		{&emailCurrentAddressPort{}, true},
		{&emailOTPResetState{}, true},
		{&guardedEmailCurrentAddress{}, true},
		{&magicLinkHTTPState{}, true},
		{&magicLinkTOTPState{}, true},
		{&magicTOTPInput{}, true},
		{&managedSCIMConnectionService{}, true},
		{&managedSCIMUsersState{}, true},
		{&mfaActiveStepUpHTTPState{}, true},
		{&mfaDisableHTTPState{}, true},
		{&mfaEnrollmentHTTPState{}, true},
		{&mfaFactorUpdateHTTPState{}, true},
		{&mfaHTTPState{}, true},
		{&mfaOTPActiveStepUpHTTPState{}, true},
		{&mfaRecoveryRegenerationHTTPState{}, true},
		{&mfaSecurityKeyStepUpHTTPState{}, true},
		{&mfaTrustedDeviceRevokeHTTPState{}, true},
		{&nativeMFAOriginalInput{}, true},
		{&organizationDeletionDelivery{}, true},
		{&organizationDeletionOAuth{}, true},
		{&organizationDeletionState{}, false},
		{&organizationHTTPState{}, true},
		{&organizationPreparedAcceptance{}, true},
		{&passkeyHTTPState{}, true},
		{&passkeyKeyedOptionsInput{}, true},
		{&passwordChangeHTTPState{}, true},
		{&passwordOTPCompletionPhase{}, true},
		{&passwordOTPSendOutput{}, true},
		{&passwordOTPSendPhase{}, true},
		{&passwordOTPSendState{}, true},
		{&passwordResetHTTPState{}, true},
		{&passwordVerificationHTTPState{}, true},
		{&phoneSigninState{}, true},
		{&providerAccessTokenHTTPRate{}, true},
		{&registrationVerificationHTTPState{}, true},
		{&scimBulkState{}, true},
		{&sessionState{}, true},
		{&ssoBreakGlassConsumeState{}, true},
		{&ssoBreakGlassIssueState{}, true},
		{&ssoDomainVerificationState{}, true},
		{&ssoEnforcementUpdateState{}, true},
		{&ssoProviderCredentialsState{}, true},
		{&ssoProviderDeletionAuditState{}, true},
		{&ssoProviderDeletionAuthorizationCacheState{}, true},
		{&ssoProviderDeletionAuthorizationState{}, true},
		{&ssoProviderDeletionOIDCCredentialState{}, true},
		{&ssoProviderDeletionOrganizationState{}, true},
		{&ssoProviderDeletionSCIMState{}, true},
		{&ssoProviderDeletionSessionState{}, true},
		{&ssoProviderDeletionState{}, true},
		{&ssoProviderDisableState{}, true},
		{&ssoProviderEnableState{}, true},
		{&ssoProviderInventoryState{}, true},
		{&ssoProviderRegisterOIDCState{}, true},
		{&ssoProviderRegisterSAMLState{}, true},
		{&ssoProviderUpdateState{}, true},
		{&storeState{}, false},
		{&trustedDeviceUseOriginal{}, true},
		{&trustedDeviceUsePhase{}, true},
		{&userStatusAdministrationState{}, true},
		{&usernameState{}, true},
	} {
		holder := reflect.ValueOf(tc.holder).Elem()
		if planted := plantSentinel(holder, false, &planting{active: map[reflect.Type]bool{}, reach: plantable(holder.Type())}); planted == 0 {
			t.Errorf("%T: no key field planted", tc.holder)
			continue
		}
		printed := tc.holder
		if tc.byValue {
			printed = holder.Interface()
		}
		var outputs []string
		for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%d"} {
			outputs = append(outputs, fmt.Sprintf(verb, printed))
		}
		if valuer, ok := printed.(slog.LogValuer); ok {
			outputs = append(outputs, valuer.LogValue().String())
		}
		var text, structured bytes.Buffer
		slog.New(slog.NewTextHandler(&text, nil)).Info("m", "v", printed)
		slog.New(slog.NewJSONHandler(&structured, nil)).Info("m", "v", printed)
		outputs = append(outputs, text.String(), structured.String())
		for _, out := range outputs {
			for _, form := range sentinelForms() {
				if strings.Contains(out, form) {
					t.Errorf("%T printed its key as %q in %q", tc.holder, form, out)
				}
			}
		}
	}
}

func sentinelForms() []string {
	raw := []byte(sentinelKey)
	decimal, goHex := make([]string, 4), make([]string, 4)
	for i := range decimal {
		decimal[i] = strconv.Itoa(int(raw[i]))
		goHex[i] = fmt.Sprintf("0x%02x", raw[i])
	}
	return []string{
		string(raw[:sentinelProbe]),
		hex.EncodeToString(raw[:8]),
		strings.ToUpper(hex.EncodeToString(raw[:8])),
		base64.StdEncoding.EncodeToString(raw[:9]),
		base64.URLEncoding.EncodeToString(raw[:9]),
		strings.Join(decimal, " "),
		strings.Join(decimal, ", "),
		strings.Join(goHex, ", "),
	}
}

// planting carries one row's planting state: the struct types on the
// current path, which stop recursion through a type
// that contains itself, and the plantable (type, named) pairs.
type planting struct {
	active map[reflect.Type]bool
	reach  map[reachKey]bool
	hops   int
}

// maxPointerHops bounds how many pointers one planted path follows. Each
// followed pointer multiplies the paths through a shared type graph, and
// a key behind more pointers than this is out of this test's reach.
const maxPointerHops = 6

type reachKey struct {
	t     reflect.Type
	named bool
}

// plantable reports which (type, named) pairs reachable from root can
// hold a plantable leaf, following the same steps as plantSentinel.
// Planting skips the rest, so a deep pointer graph without key fields is
// not walked path by path.
func plantable(root reflect.Type) map[reachKey]bool {
	next := map[reachKey][]reachKey{}
	reach := map[reachKey]bool{}
	var visit func(k reachKey)
	add := func(k, child reachKey) {
		next[k] = append(next[k], child)
		visit(child)
	}
	visit = func(k reachKey) {
		if _, seen := next[k]; seen {
			return
		}
		next[k] = []reachKey{}
		switch k.t.Kind() {
		case reflect.String:
			reach[k] = k.named
		case reflect.Slice, reflect.Array:
			if k.t.Elem().Kind() == reflect.Uint8 {
				reach[k] = k.t.Kind() == reflect.Slice || k.t.Len() >= sentinelProbe
				return
			}
			add(k, reachKey{k.t.Elem(), k.named})
		case reflect.Map:
			add(k, reachKey{k.t.Elem(), k.named})
		case reflect.Pointer:
			switch k.t.Elem().Kind() {
			case reflect.Struct, reflect.Array, reflect.Slice, reflect.Map, reflect.String:
				add(k, reachKey{k.t.Elem(), k.named})
			case reflect.Invalid, reflect.Bool, reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64,
				reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Uintptr,
				reflect.Float32, reflect.Float64, reflect.Complex64, reflect.Complex128, reflect.Chan, reflect.Func,
				reflect.Interface, reflect.Pointer, reflect.UnsafePointer:
				// planting does not allocate through these.
			}
		case reflect.Struct:
			for i := range k.t.NumField() {
				field := k.t.Field(i)
				add(k, reachKey{field.Type, sentinelKeyName.MatchString(field.Name)})
			}
		case reflect.Invalid, reflect.Bool, reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64,
			reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Uintptr,
			reflect.Float32, reflect.Float64, reflect.Complex64, reflect.Complex128, reflect.Chan, reflect.Func,
			reflect.Interface, reflect.UnsafePointer:
			// Holds no plantable leaf.
		}
	}
	visit(reachKey{root, false})
	for changed := true; changed; {
		changed = false
		for k, children := range next {
			if reach[k] {
				continue
			}
			for _, child := range children {
				if reach[child] {
					reach[k], changed = true, true
					break
				}
			}
		}
	}
	return reach
}

// plantSentinel writes the sentinel into every key-named string and
// every byte slice or array of at least sentinelProbe bytes reachable from
// v through values, arrays, slices and maps, and reports how many it
// planted. Every holder here claims redaction in Format, so nothing is
// skipped as non-secret: a digest it holds must not print either. Pointers are allocated and followed too: fmt prints only their
// address, but slog's JSON handler encodes through them.
func plantSentinel(v reflect.Value, named bool, state *planting) int {
	if !state.reach[reachKey{v.Type(), named}] {
		return 0
	}
	switch v.Kind() {
	case reflect.Struct:
		if state.active[v.Type()] {
			return 0
		}
		state.active[v.Type()] = true
		defer delete(state.active, v.Type())
		planted := 0
		for i := range v.NumField() {
			field := v.Field(i)
			if !field.CanSet() {
				field = reflect.NewAt(field.Type(), unsafe.Pointer(field.UnsafeAddr())).Elem()
			}
			planted += plantSentinel(field, sentinelKeyName.MatchString(v.Type().Field(i).Name), state)
		}
		return planted
	case reflect.String:
		if named {
			v.SetString(sentinelKey)
			return 1
		}
	case reflect.Slice:
		if v.Type().Elem().Kind() == reflect.Uint8 {
			v.SetBytes([]byte(sentinelKey))
			return 1
		}
		element := reflect.MakeSlice(v.Type(), 1, 1)
		if planted := plantSentinel(element.Index(0), named, state); planted > 0 {
			v.Set(element)
			return planted
		}
	case reflect.Array:
		if v.Type().Elem().Kind() == reflect.Uint8 {
			for i := range v.Len() {
				v.Index(i).SetUint(uint64(sentinelKey[i%len(sentinelKey)]))
			}
			return 1
		}
		planted := 0
		for i := range v.Len() {
			planted += plantSentinel(v.Index(i), named, state)
		}
		return planted
	case reflect.Map:
		element := reflect.New(v.Type().Elem()).Elem()
		if planted := plantSentinel(element, named, state); planted > 0 {
			v.Set(reflect.MakeMap(v.Type()))
			v.SetMapIndex(reflect.New(v.Type().Key()).Elem(), element)
			return planted
		}
	case reflect.Pointer:
		switch v.Type().Elem().Kind() {
		case reflect.Struct, reflect.Array, reflect.Slice, reflect.Map, reflect.String:
			if state.hops == maxPointerHops {
				return 0
			}
			target := reflect.New(v.Type().Elem())
			state.hops++
			planted := plantSentinel(target.Elem(), named, state)
			state.hops--
			if planted > 0 {
				v.Set(target)
				return planted
			}
		case reflect.Invalid, reflect.Bool, reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64,
			reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Uintptr,
			reflect.Float32, reflect.Float64, reflect.Complex64, reflect.Complex128, reflect.Chan, reflect.Func,
			reflect.Interface, reflect.Pointer, reflect.UnsafePointer:
			// Not allocated: no key leaf sits directly behind these.
		}
	case reflect.Invalid, reflect.Bool, reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64,
		reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Uintptr,
		reflect.Float32, reflect.Float64, reflect.Complex64, reflect.Complex128, reflect.Chan, reflect.Func,
		reflect.Interface, reflect.UnsafePointer:
		// Not key material, or printed only as an address.
	}
	return 0
}
