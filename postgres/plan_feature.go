package postgres

import (
	"bytes"
	"crypto/sha256"

	identity "github.com/faustbrian/go-identity"
)

// FeaturePlanDigest structurally binds an explicit feature preparation profile,
// ordered contributor identities, exact schema, required audits and lifecycle
// declaration to the command binding and nonzero fingerprint. Digest is excluded.
// It performs no I/O, registry lookup, authorization or native schema validation.
// Trusted adapters must declare every required action; these bounds do not prove
// that declaration complete. The coordinator alone computes authoritative keyed
// intent and matches its frozen registry. Preparation grants no reservation,
// Work or execution readiness. Only the exact native registration-email,
// password-reset, magic-link, OAuth-signin, organization-invitation and
// anonymous-upgrade profiles support original proof consumption
// through their typed atomic phases. Other capability/cascade inputs are rejected. Invalid
// input returns redacted identity.InvalidInputError. Do not mutate inputs
// concurrently with this call.
func FeaturePlanDigest(binding identity.CommandBinding, fingerprint [32]byte, plan CommandPlan) ([32]byte, error) {
	b, err := encodeFeaturePlan(binding, fingerprint, plan)
	if err != nil {
		return [32]byte{}, err
	}
	return sha256.Sum256(b), nil
}

func encodeFeaturePlan(binding identity.CommandBinding, fingerprint [32]byte, p CommandPlan) ([]byte, error) {
	return encodeFeaturePlanMode(binding, fingerprint, p, false)
}

// proofBase is private to fixed-depth, closed consumption envelopes. Public
// preparation never admits their proof-free base as a standalone declaration.
func encodeFeaturePlanMode(binding identity.CommandBinding, fingerprint [32]byte, p CommandPlan, proofBase bool) ([]byte, error) {
	if !proofBase && currentAddressChangeConfirmationClaimed(binding, p) {
		return encodeCurrentAddressChangeConfirmationPlan(binding, fingerprint, p)
	}
	if currentAddressChangeRequestClaimed(binding, p) && (proofBase || !validCurrentAddressChangeRequestDeclaration(binding, p)) {
		return nil, invalidPlan()
	}
	if p.Feature != nil && p.Feature.Operation.SchemaID == identity.OTPPasswordResetRequestOperation().SchemaID &&
		(!validOTPResetRequestDeclaration(binding, p) || !validOTPResetRequestDelivery(binding, p)) {
		return nil, invalidPlan()
	}
	if p.CaptchaConfigurationSuccessor && (proofBase || !validCaptchaConfigurationSuccessorPlan(binding, p)) {
		return nil, invalidPlan()
	}
	if requiredPasswordChangeBinding(binding) {
		if !proofBase {
			return encodeProtectedSingleProofPlan(binding, fingerprint, p)
		}
		if !validRequiredPasswordChangeBase(p) {
			return nil, invalidPlan()
		}
	}
	if p.Feature != nil && p.Feature.Operation == CanonicalSessionRevokeOneRegistration().Operation && (proofBase || !validCanonicalSessionRevokedPlan(binding, p)) {
		return nil, invalidPlan()
	}
	if p.Feature != nil && p.Feature.Operation == CanonicalSessionRevokeFamilyRegistration().Operation && (proofBase || !validCanonicalSessionFamilyRevokedPlan(binding, p)) {
		return nil, invalidPlan()
	}
	if p.Feature != nil && p.Feature.Operation == identity.RiskPolicyChangeOperation() && (proofBase || !validCanonicalRiskPolicyPlan(binding, p)) {
		return nil, invalidPlan()
	}
	if p.Lifecycle != nil && p.Lifecycle.CanonicalEventID != "" && !validCanonicalSitePlan(binding, p) && !validCanonicalHIBPCacheResetPlan(binding, p) && !validCanonicalHIBPConfigurationPlan(binding, p) && !validCanonicalSessionRevokedPlan(binding, p) && !validCanonicalSessionFamilyRevokedPlan(binding, p) && !validCanonicalRiskPolicyPlan(binding, p) {
		return nil, invalidPlan()
	}
	scimApply := scimManagedReconcileApplyClaimed(binding.OperationID, binding.SchemaID)
	if (scimApply || p.SCIMReconcileApply != nil) && (proofBase || !validSCIMManagedReconcileApplyPlan(binding, p)) {
		return nil, invalidPlan()
	}
	scimWithdrawal := scimManagedReconcileWithdrawalClaimed(binding.OperationID, binding.SchemaID)
	if (scimWithdrawal || p.SCIMManagedReconcileWithdrawal != nil) && (proofBase || !validSCIMManagedReconcileWithdrawalPlan(binding, p)) {
		return nil, invalidPlan()
	}
	if adminMFARecoveryIssueCaptureClaimed(binding) && (proofBase || !validAdminMFARecoveryIssueCaptureDeclaration(binding, p)) {
		return nil, invalidPlan()
	}
	if adminMFARecoveryIssueClaimed(binding) && (proofBase || !validAdminMFARecoveryIssueDeclaration(binding, p)) {
		return nil, invalidPlan()
	}
	bearer := sessionBearerRegistration(binding.OperationID, binding.SchemaID)
	bearerAuthorize := bearer == SessionBearerAuthorizeRegistration()
	bearerIssue := bearer == SessionBearerIssueRegistration()
	if !bearerAuthorize && !bearerIssue && p.SessionBearerSourceVersion != 0 {
		return nil, invalidPlan()
	}
	if bearerAuthorize && (proofBase || !validSessionBearerAuthorizePlan(binding, p)) {
		return nil, invalidPlan()
	}
	if bearerIssue {
		if !proofBase {
			return encodeProtectedSingleProofPlan(binding, fingerprint, p)
		}
		if !validSessionBearerIssueBase(binding, p) {
			return nil, invalidPlan()
		}
	}
	oauthTokenAccess := oauthAccountAccessTokenClaimed(binding.OperationID, binding.SchemaID)
	if oauthTokenAccess {
		if proofBase || !validOAuthAccountAccessTokenPlan(binding, p) {
			return nil, invalidPlan()
		}
	} else if p.OAuthAccountAccessTokenGeneration != 0 {
		return nil, invalidPlan()
	}
	if p.CaptchaEvidence != nil && p.CaptchaEvidence.PasskeySigninAnonymousFlow != "" && !validPasskeySigninCaptchaBridge(binding, p) {
		return nil, invalidPlan()
	}
	scimDryRun := scimManagedReconcileClaimed(binding.OperationID, binding.SchemaID)
	if scimDryRun && (proofBase || !validSCIMManagedReconcileDryRunPlan(binding, p)) || !scimDryRun && p.SCIMReconcileDryRunVersion != 0 {
		return nil, invalidPlan()
	}
	if p.PhoneSignupRequestAcceptance {
		if proofBase {
			return nil, invalidPlan()
		}
		return encodePhoneSignupRequestAcceptancePlan(binding, fingerprint, p)
	}
	auditExport := auditExportClaimed(binding.OperationID, binding.SchemaID)
	if auditExport && (proofBase || !validAuditExportPlan(binding, p)) {
		return nil, invalidPlan()
	}
	if privacyArchiveHoldClaimed(binding.OperationID, binding.SchemaID) && (proofBase || !validPrivacyArchiveHoldPlan(binding, p)) {
		return nil, invalidPlan()
	}
	if p.Feature != nil && sessionAccountSetRegistration(p.Feature.Operation) != (FeatureRegistration{}) && (proofBase || !validSessionAccountSetPlan(binding, p)) {
		return nil, invalidPlan()
	}
	if !proofBase && p.Feature != nil && (p.Feature.Operation == oauthSessionTokenOperation() || p.Feature.Operation.OperationID == SessionTransferConsumeRegistration().Operation.OperationID ||
		binding.OperationID == privacyDownloadPurpose || binding.SchemaID == PrivacyExportDownloadOperation().SchemaID) {
		return encodeProtectedSingleProofPlan(binding, fingerprint, p)
	}
	if p.SignupCaptchaRequired && !signupCaptchaProfile(binding, p) {
		return nil, invalidPlan()
	}
	denialOnly := p.SCIMBulkDenial != 0
	privacyDownloadIssue := binding.OperationID == privacyDownloadIssuanceID || binding.SchemaID == PrivacyExportDownloadIssuanceOperation().SchemaID
	privacyDownloadConsume := binding.OperationID == privacyDownloadPurpose || binding.SchemaID == PrivacyExportDownloadOperation().SchemaID
	cancelRegistration := PrivacyExportCancellationRegistration()
	privacyCancellation := binding.OperationID == privacyExportCancellationID || binding.SchemaID == cancelRegistration.Operation.SchemaID
	if privacyDownloadIssue && (proofBase || !validPrivacyDownloadIssuanceBase(binding, p)) ||
		privacyDownloadConsume && (!proofBase || !validPrivacyDownloadConsumptionBase(binding, p)) ||
		!privacyDownloadIssue && !privacyDownloadConsume && p.PrivacyExportDownloadGeneration != 0 ||
		privacyCancellation && (proofBase || !validPrivacyExportCancellationPlan(binding, p)) ||
		!privacyCancellation && p.PrivacyExportCancellationVersion != 0 {
		return nil, invalidPlan()
	}
	breakGlassIssue := binding.OperationID == ssoBreakGlassIssueID
	breakGlassConsume := binding.OperationID == ssoBreakGlassConsumeID
	if breakGlassConsume && !proofBase {
		return encodeSSOBreakGlassConsumePlan(binding, fingerprint, p)
	}
	if breakGlassIssue && (proofBase || !validSSOBreakGlassIssueBase(binding, p)) ||
		breakGlassConsume && !validSSOBreakGlassConsumeBase(binding, p) ||
		!breakGlassIssue && !breakGlassConsume && p.SSOBreakGlassPolicyVersion != 0 || p.SSOBreakGlassConsumption != nil {
		return nil, invalidPlan()
	}
	if p.Feature != nil && p.Feature.Operation.OperationID == scimBulkInvalidChildID && !scimBulkInvalidChildDenialCode(p.SCIMBulkDenial) {
		return nil, invalidPlan()
	}
	if denialOnly && (proofBase || !validSCIMBulkDenialPlan(binding, p)) {
		return nil, invalidPlan()
	}
	if !proofBase && !denialOnly && (p.SCIMUserUpdate != nil || p.Feature != nil && scimUserUpdateSelected(p.Feature.Operation)) {
		return encodeSCIMUserUpdatePlan(binding, fingerprint, p)
	}
	if p.AccountLinkState != nil {
		return nil, invalidPlan()
	}
	if oauthProxyStartSelected(p) && !validOAuthProxyStartPlan(binding, p) {
		return nil, invalidPlan()
	}
	if oauthProxyRetirementSelected(p) && !validOAuthProxyRetirementPlan(binding, p) {
		return nil, invalidPlan()
	}
	if oneTapOriginRetirementSelected(p) && !validOneTapOriginRetirementPlan(binding, p) {
		return nil, invalidPlan()
	}
	if !proofBase && p.Feature != nil && oauthCallbackDenialSelected(p.Feature.Operation) {
		return encodeOAuthCallbackDenialPlan(binding, fingerprint, p)
	}
	if !proofBase && binding.OperationID == ssoSAMLLogoutRelaySettlePurpose {
		return encodeSSOSAMLLogoutRelaySettlementPlan(binding, fingerprint, p)
	}
	if !proofBase && p.Feature != nil && (p.Feature.Operation == OAuthProxyForwardOperation() || oneTapCallbackOperation(p.Feature.Operation) || p.Feature.Operation == identity.OAuthReauthenticationOperation() || ssoEnterpriseConsumptionOperation(p.Feature.Operation) || p.Feature.Operation == oauthSigninAccountOperation() && p.Capability != nil) {
		return encodeProviderSigninConsumptionPlan(binding, fingerprint, p)
	}
	if p.APIKeyVerification != nil {
		return encodeAPIKeyVerificationPlan(binding, fingerprint, p)
	}
	if !proofBase && p.Feature != nil && isAPIKeyVerificationOperation(p.Feature.Operation) {
		return nil, invalidPlan()
	}
	if p.PasskeyRegistration != nil {
		return encodePasskeyRegistrationPlan(binding, fingerprint, p)
	}
	if p.Feature != nil && p.Feature.Operation.SchemaID == anonymousUpgradePreparationOperation().SchemaID && !validAnonymousUpgradePreparation(binding, p) {
		return nil, invalidPlan()
	}
	if p.OrganizationInvitationOrigin != nil && !validOrganizationInvitationOrigin(p) {
		return nil, invalidPlan()
	}
	if p.MFACompletion != nil {
		return encodeMFACompletionPlan(binding, fingerprint, p)
	}
	if p.MFAContinuation != nil {
		return encodeMFAContinuationPlanMode(binding, fingerprint, p, false)
	}
	if !proofBase && p.CapabilityIssuance != nil && p.CapabilityIssuance.MFAContinuationUserID != "" {
		return nil, invalidPlan()
	}
	if p.MagicLinkRequestAcceptance {
		return encodeMagicLinkRequestAcceptancePlan(binding, fingerprint, p)
	}
	if p.Feature != nil && p.Feature.Operation.OperationID == "identity.magic-link.consume" && !proofBase {
		return encodeMagicLinkConsumptionPlan(binding, fingerprint, p)
	}
	if p.MagicLinkRegistration != nil {
		return nil, invalidPlan()
	}
	if p.Feature != nil && (passwordResetOperation(p.Feature.Operation) || p.Feature.Operation.OperationID == identity.OTPPasswordResetOperation().OperationID || p.Feature.Operation.OperationID == "identity.phone.password-reset-complete") && !proofBase {
		return encodeCredentialResetPlan(binding, fingerprint, p)
	}
	if p.Feature != nil && p.Feature.Operation == organizationInvitationAcceptOperation() && !proofBase {
		return encodeOrganizationInvitationConsumptionPlan(binding, fingerprint, p)
	}
	if p.Feature != nil && p.Feature.Operation == ssoDomainEvidenceOperation() && p.Capability != nil && !proofBase {
		return encodeProtectedSingleProofPlan(binding, fingerprint, p)
	}
	if p.Feature != nil && p.Feature.Operation.OperationID == "identity.anonymous.upgrade" && !proofBase && !anonymousUpgradePreparationSelected(p) {
		return encodeAnonymousUpgradePlan(binding, fingerprint, p)
	}
	if p.Capability != nil {
		return encodeEmailVerificationPlan(binding, fingerprint, p)
	}
	if p.SignupAcceptance {
		return encodeSignupAcceptancePlan(binding, fingerprint, p)
	}
	if validateCaptchaReplayPlan(binding, p) != nil || validateCaptchaEvidencePlan(binding, p) != nil || validateOTPPlan(p) != nil {
		return nil, invalidPlan()
	}
	if p.IdentifierAdmission != nil {
		return nil, invalidPlan()
	}
	// The suppressed phone reset request issues and delivers nothing. Refuse
	// its effects before the wrappers strip them from the base they validate.
	if p.Feature != nil && p.Feature.Operation == PhonePasswordResetSuppressedRequestOperation() && (p.Delivery != nil || p.CapabilityIssuance != nil || p.Capability != nil) {
		return nil, invalidPlan()
	}
	if p.Delivery != nil {
		return encodeDeliveryWrappedPlan(binding, fingerprint, p, encodeFeaturePlan)
	}
	if p.CapabilityIssuance != nil {
		return encodeIssuanceWrappedPlan(binding, fingerprint, p, encodeFeaturePlan)
	}
	if p.OrganizationInvitationOrigin != nil {
		return encodeOrganizationInvitationOrigin(binding, fingerprint, p)
	}
	if p.Feature != nil && (p.Feature.Operation.OperationID == "identity.phone.password-reset-complete" && (!proofBase || p.Feature.Operation != phonePasswordResetOperation()) || p.Feature.Operation.OperationID == "identity.phone.password-reset-request" && (!riskInitiationOperation(p.Feature.Operation) && p.Feature.Operation != PhonePasswordResetSuppressedRequestOperation() || p.RiskEvidence == nil)) {
		return nil, invalidPlan()
	}
	count, requiredOutboxes := 4, 1
	noLifecycle := denialOnly || breakGlassIssue || breakGlassConsume || privacyDownloadIssue || privacyDownloadConsume || privacyCancellation || auditExport || scimDryRun || scimWithdrawal || scimApply || oauthTokenAccess || bearerAuthorize || bearerIssue
	if noLifecycle {
		count, requiredOutboxes = 3, 0
	}
	auditPolicyUpdate := auditRetentionOwnedSelected(p.Feature)
	if auditPolicyUpdate {
		if !validAuditRetentionOwnedDeclaration(p) {
			return nil, invalidPlan()
		}
	}
	combinedAudit := auditPolicyUpdate || auditExport
	if combinedAudit {
		// These exact profiles use the feature's own protected audit instance.
		count--
	}
	if p.OTP != nil && p.Feature.Contributor != otpDescriptor() {
		count++
	}
	if p.RiskEvidence != nil || p.CommandCounters != nil || p.CaptchaEvidence != nil {
		count++
	}
	if p.CommandCounters != nil && (p.SubjectType == "" || p.RiskEvidence != nil || p.CommandCounters.PolicyVersion == 0 || p.CommandCounters.Fingerprint == ([32]byte{})) {
		return nil, invalidPlan()
	}
	// A password compromise plan adds its registered synchronous consumer
	// contributors after the base roles. Their number comes from the plan's
	// own list; the coordinator checks each against the registry by name.
	compromise := p.Feature != nil && passwordCompromiseCascadeSelected(p.Feature.Operation)
	if p.Feature == nil || fingerprint == ([32]byte{}) || binding.ValidateFor(p.Feature.Operation) != nil || !featureContributorOwns(p.Feature.Contributor, p.Feature.Operation) || !validContributorDescriptor(p.Feature.Contributor) || p.Capability != nil ||
		!compromise && len(p.Contributors) != count || compromise && len(p.Contributors) < count || len(p.Audits) == 0 || len(p.Audits) > 64 || !noLifecycle && (p.Lifecycle == nil || !featureEventName(p.Lifecycle.EventType)) || validateRiskPlan(binding, p) != nil {
		return nil, invalidPlan()
	}
	if p.SubjectType != "" && !auditName(p.SubjectType) {
		return nil, invalidPlan()
	}
	l := p.Lifecycle
	if p.Feature.Operation.SubjectRequirement == identity.FeatureSubjectRecord &&
		(p.SubjectType != recordFeatureSubject(*p.Feature) || l == nil || l.EventType != recordFeatureEvent(*p.Feature) ||
			len(p.Audits) != 1 || p.Audits[0].EventType != binding.OperationID) {
		return nil, invalidPlan()
	}
	if !noLifecycle && p.Feature.Operation.ValidateRecordVersions(l.BeforeVersion, l.AfterVersion) != nil {
		return nil, invalidPlan()
	}
	entries := make([][]byte, len(p.Contributors))
	seen := make(map[string]bool, len(p.Contributors))
	domains, audits, outboxes, features, risks, otps, consumers := 0, 0, 0, 0, 0, 0, 0
	for i, d := range p.Contributors {
		if !validContributorDescriptor(d) || seen[d.ContractID] {
			return nil, invalidPlan()
		}
		seen[d.ContractID] = true
		switch {
		case d == p.Feature.Contributor:
			features++
			if combinedAudit {
				audits++
			}
			if d == otpDescriptor() {
				otps++
			}
		case p.OTP != nil && d == otpDescriptor():
			otps++
		case d.Owner == "identity/postgres":
			domains++
		case d.Owner == "audit/postgres":
			audits++
		case d.Owner == "outbox/postgres" && d.ContractID == "identity.lifecycle" && d.Version == 1:
			outboxes++
		case (p.RiskEvidence != nil || p.CommandCounters != nil || p.CaptchaEvidence != nil) && d == (ContributorDescriptor{Owner: "identity/risk/postgres", ContractID: "identity.risk.store", Version: 1}):
			risks++
		case compromise:
			consumers++
		default:
			return nil, invalidPlan()
		}
		entries[i] = cborMap(map[string][]byte{"owner": cborText(d.Owner), "contract_id": cborText(d.ContractID), "version": cborUint(uint64(d.Version))})
	}
	if domains != 1 || audits != 1 || outboxes != requiredOutboxes || features != 1 || len(p.Contributors) != count+consumers || p.OTP != nil && otps != 1 || (p.RiskEvidence != nil || p.CommandCounters != nil || p.CaptchaEvidence != nil) && risks != 1 {
		return nil, invalidPlan()
	}
	events := make([][]byte, len(p.Audits))
	for i, a := range p.Audits {
		if p.SubjectType == "" && a.RetentionClass != "" || p.SubjectType != "" && a.RetentionClass != "standard" && a.RetentionClass != "protected" {
			return nil, invalidPlan()
		}
		if !featureEventName(a.EventType) || a.SchemaVersion != 1 || a.BindingDigest == ([32]byte{}) || a.RetentionPolicyVersion == 0 || a.RequiredRecordCount != 1 || !a.Required || a.MaxRecordBytes == 0 || a.MaxRecordBytes > 16384 || a.MaxAggregateBytes < a.MaxRecordBytes || a.MaxAggregateBytes > 16384 || i > 0 && p.Audits[i-1].EventIndex >= a.EventIndex {
			return nil, invalidPlan()
		}
		events[i] = cborMap(map[string][]byte{"event_type": cborText(a.EventType), "schema_version": cborUint(uint64(a.SchemaVersion)), "event_index": cborUint(uint64(a.EventIndex)), "binding_digest": cborBytes(a.BindingDigest[:]), "retention_policy_version": cborUint(a.RetentionPolicyVersion), "required_record_count": cborUint(uint64(a.RequiredRecordCount)), "max_record_bytes": cborUint(uint64(a.MaxRecordBytes)), "max_aggregate_bytes": cborUint(uint64(a.MaxAggregateBytes)), "required": cborBool(a.Required)})
		if p.SubjectType != "" {
			events[i] = cborMap(map[string][]byte{"event_type": cborText(a.EventType), "schema_version": cborUint(uint64(a.SchemaVersion)), "event_index": cborUint(uint64(a.EventIndex)), "binding_digest": cborBytes(a.BindingDigest[:]), "retention_policy_version": cborUint(a.RetentionPolicyVersion), "retention_class": cborText(a.RetentionClass), "required_record_count": cborUint(uint64(a.RequiredRecordCount)), "max_record_bytes": cborUint(uint64(a.MaxRecordBytes)), "max_aggregate_bytes": cborUint(uint64(a.MaxAggregateBytes)), "required": cborBool(a.Required)})
		}
	}
	d := p.Feature.Operation
	featureFields := map[string][]byte{"owner": cborText(d.Owner), "operation_id": cborText(d.OperationID), "schema_id": cborText(d.SchemaID), "schema_version": cborUint(uint64(d.SchemaVersion)), "record_requirement": cborUint(uint64(d.RecordRequirement)), "contributor": cborMap(map[string][]byte{"owner": cborText(p.Feature.Contributor.Owner), "contract_id": cborText(p.Feature.Contributor.ContractID), "version": cborUint(uint64(p.Feature.Contributor.Version))})}
	if d.SubjectRequirement != identity.FeatureSubjectUser {
		featureFields["subject_requirement"] = cborUint(uint64(d.SubjectRequirement))
	}
	if d.VersionPolicy != identity.FeatureVersionSequential {
		featureFields["version_policy"] = cborUint(uint64(d.VersionPolicy))
	}
	feature := cborMap(featureFields)
	fields := map[string][]byte{"profile": cborText("identity-feature-plan-v1"), "binding": cborMap(commandScope(binding)), "fingerprint": cborBytes(fingerprint[:]), "contributors": cborArray(entries), "audits": cborArray(events), "feature": feature}
	if bearerAuthorize || bearerIssue {
		profile := sessionBearerAuthorizeProfile
		if bearerIssue {
			profile = sessionBearerIssueBaseProfile
		}
		fields["profile"] = cborText(profile)
		fields["subject_type"] = cborText(p.SubjectType)
		fields["source_version"] = cborUint(p.SessionBearerSourceVersion)
		fields["command_counters"] = encodeCommandCounterPlan(*p.CommandCounters)
		return cborMap(fields), nil
	}
	if oauthTokenAccess {
		fields["profile"] = cborText(oauthAccountAccessTokenProfile)
		fields["subject_type"] = cborText(p.SubjectType)
		fields["vault_generation"] = cborUint(p.OAuthAccountAccessTokenGeneration)
		return cborMap(fields), nil
	}
	if scimDryRun {
		fields["profile"] = cborText(scimManagedReconcileDryRunProfile)
		fields["subject_type"] = cborText(p.SubjectType)
		fields["connection_version"] = cborUint(p.SCIMReconcileDryRunVersion)
		return cborMap(fields), nil
	}
	if scimWithdrawal {
		w := p.SCIMManagedReconcileWithdrawal
		fields["profile"] = cborText(scimManagedReconcileWithdrawalProfile)
		fields["subject_type"] = cborText(p.SubjectType)
		fields["withdrawal"] = cborMap(map[string][]byte{"parent": cborText(string(w.ParentCommandID)), "commitment": cborBytes(w.Commitment[:]), "version": cborUint(w.ContributionVersion)})
		return cborMap(fields), nil
	}
	if scimApply {
		a := p.SCIMReconcileApply
		fields["profile"] = cborText(scimManagedReconcileApplyProfile)
		fields["subject_type"] = cborText(p.SubjectType)
		fields["apply_preparation"] = cborMap(map[string][]byte{
			"connection_version": cborUint(a.ConnectionVersion), "organization": cborText(a.OrganizationID),
			"child_command": cborText(string(a.ChildCommandID)), "child_user": cborText(string(a.ChildUserID)),
			"child_resource": cborText(a.ChildResourceID), "candidate_digest": cborBytes(a.CandidateDigest[:]),
		})
		return cborMap(fields), nil
	}
	if auditExport {
		fields["profile"] = cborText(auditExportProfile)
		fields["subject_type"] = cborText(p.SubjectType)
		return cborMap(fields), nil
	}
	if privacyCancellation {
		fields["profile"] = cborText(privacyExportCancellationProfile)
		fields["subject_type"] = cborText(p.SubjectType)
		fields["cancel_version"] = cborUint(p.PrivacyExportCancellationVersion)
		return cborMap(fields), nil
	}
	if privacyDownloadIssue || privacyDownloadConsume {
		fields["profile"] = cborText(privacyDownloadIssuanceProfile)
		if privacyDownloadConsume {
			fields["profile"] = cborText(privacyDownloadConsumptionBaseProfile)
		}
		fields["subject_type"] = cborText(p.SubjectType)
		fields["publication_generation"] = cborUint(p.PrivacyExportDownloadGeneration)
		return cborMap(fields), nil
	}
	if breakGlassConsume {
		fields["profile"] = cborText(ssoBreakGlassConsumeBaseProfile)
		fields["subject_type"] = cborText(p.SubjectType)
		fields["policy_version"] = cborUint(p.SSOBreakGlassPolicyVersion)
		return cborMap(fields), nil
	}
	if breakGlassIssue {
		fields["profile"] = cborText(ssoBreakGlassIssueProfile)
		fields["subject_type"] = cborText(p.SubjectType)
		if p.SSOBreakGlassPolicyVersion != 0 {
			fields["profile"] = cborText(ssoBreakGlassIssueVersionedProfile)
			fields["policy_version"] = cborUint(p.SSOBreakGlassPolicyVersion)
		}
		return cborMap(fields), nil
	}
	if denialOnly {
		fields["profile"] = cborText(scimBulkDenialProfile)
		fields["subject_type"] = cborText(p.SubjectType)
		fields["denial_code"] = cborUint(uint64(p.SCIMBulkDenial))
		return cborMap(fields), nil
	}
	lifecycle := map[string][]byte{"event_type": cborText(l.EventType), "event_index": cborUint(uint64(l.EventIndex)), "before_version": cborUint(l.BeforeVersion), "after_version": cborUint(l.AfterVersion)}
	if l.CanonicalEventID != "" {
		lifecycle["canonical_event_id"] = cborText(string(l.CanonicalEventID))
	}
	fields["lifecycle"] = cborMap(lifecycle)
	if p.SubjectType != "" {
		fields["profile"] = cborText("identity-feature-plan-v2")
		fields["subject_type"] = cborText(p.SubjectType)
	}
	if p.RiskEvidence != nil {
		fields["profile"] = cborText("identity-feature-risk-plan-v1")
		fields["risk_evidence"] = encodeRiskPlan(p.RiskEvidence)
	}
	if p.CommandCounters != nil {
		fields["profile"] = cborText("identity-feature-command-counters-v1")
		fields["command_counters"] = encodeCommandCounterPlan(*p.CommandCounters)
	}
	if p.CaptchaReplayReservation {
		fields["profile"] = cborText("identity-feature-captcha-replay-v1")
		fields["captcha_replay"] = cborBool(true)
	}
	if p.CaptchaEvidence != nil {
		fields["profile"] = cborText("identity-feature-captcha-use-v1")
		fields["captcha_evidence"] = encodeCaptchaEvidencePlan(p.CaptchaEvidence)
	}
	if p.OTP != nil {
		fields["profile"] = cborText("identity-feature-otp-attempt-v1")
		fields["otp_attempt"] = encodeOTPPlan(p.OTP)
	}
	if p.CaptchaConfigurationSuccessor {
		fields["profile"] = cborText(captchaConfigurationSuccessorProfile)
	}
	return cborMap(fields), nil
}

func featureEventName(s string) bool {
	if len(s) == 0 || len(s) > 128 || s[0] < 'a' || s[0] > 'z' {
		return false
	}
	for _, b := range []byte(s) {
		if !(b >= 'a' && b <= 'z' || b >= '0' && b <= '9' || b == '.' || b == '_' || b == '-') {
			return false
		}
	}
	return true
}

func (c *Coordinator) prepareFeature(binding identity.CommandBinding, command identity.Command, spec identity.FeatureCommandSpec, p CommandPlan) (claimRequest, CommandPlan, *admittedKernelPlan, error) {
	fail := func() (claimRequest, CommandPlan, *admittedKernelPlan, error) {
		return claimRequest{}, CommandPlan{}, nil, invalidPlan()
	}
	if binding != spec.Binding || p.Feature == nil || p.Feature.Operation != spec.Operation ||
		privacyArchiveHoldClaimed(binding.OperationID, binding.SchemaID) && !validPrivacyArchiveHoldPlan(binding, p) {
		return fail()
	}
	if breakGlassIssueSelected(p.Feature) {
		intent, ok := decodeSSOBreakGlassIssue(command)
		if !ok || p.SSOBreakGlassPolicyVersion != 0 && p.SSOBreakGlassPolicyVersion != intent.PolicyVersion {
			return fail()
		}
		p.SSOBreakGlassPolicyVersion = intent.PolicyVersion
	} else if breakGlassConsumeSelected(p.Feature) {
		intent, ok := decodeSSOBreakGlassConsume(command)
		if !ok || p.SSOBreakGlassPolicyVersion != 0 && p.SSOBreakGlassPolicyVersion != intent.PolicyVersion ||
			p.SSOBreakGlassConsumption != nil && *p.SSOBreakGlassConsumption != intent {
			return fail()
		}
		p.SSOBreakGlassPolicyVersion, p.SSOBreakGlassConsumption = intent.PolicyVersion, &intent
	} else if p.SSOBreakGlassPolicyVersion != 0 {
		return fail()
	}
	if _, err := c.registry.selectFeatureOperation(*p.Feature); err != nil {
		return fail()
	}
	entries, err := c.registry.selectContributors(p.Contributors)
	if err != nil {
		return fail()
	}
	for _, entry := range entries {
		if entry.descriptor.Owner == "audit/postgres" {
			if _, ok := entry.contributor.(AuditContributor); !ok {
				return fail()
			}
		}
		if entry.descriptor.Owner == "outbox/postgres" {
			if _, ok := entry.contributor.(LifecycleContributor); !ok {
				return fail()
			}
			if !canonicalContributorSupports(entry.contributor, p) {
				return fail()
			}
		}
	}
	q, err := prepareClaim(command, c.keys.retained[c.keys.current])
	if err != nil || !validClaim(q, c.keys) || !bytes.Equal(q.safeFields, commandSafeFields(binding, &spec.Operation)) {
		return fail()
	}
	snapshot := CommandPlan{Contributors: append([]ContributorDescriptor(nil), p.Contributors...), Audits: append([]AuditPlan(nil), p.Audits...), Capability: p.Capability, SubjectType: p.SubjectType, CaptchaReplayReservation: p.CaptchaReplayReservation, SignupAcceptance: p.SignupAcceptance}
	snapshot.SignupCaptchaRequired = p.SignupCaptchaRequired
	snapshot.PrivacyExportDownloadGeneration = p.PrivacyExportDownloadGeneration
	snapshot.PrivacyExportCancellationVersion = p.PrivacyExportCancellationVersion
	snapshot.APIKeyVerification = cloneAPIKeyVerificationPlan(p.APIKeyVerification)
	snapshot.SSOBreakGlassPolicyVersion = p.SSOBreakGlassPolicyVersion
	snapshot.SSOBreakGlassConsumption = cloneSSOBreakGlassConsumption(p.SSOBreakGlassConsumption)
	snapshot.SCIMUserUpdate = cloneSCIMUserUpdatePlan(p.SCIMUserUpdate)
	snapshot.SCIMBulkDenial = p.SCIMBulkDenial
	snapshot.SCIMReconcileDryRunVersion = p.SCIMReconcileDryRunVersion
	snapshot.SCIMManagedReconcileWithdrawal = cloneSCIMManagedReconcileWithdrawal(p.SCIMManagedReconcileWithdrawal)
	snapshot.SCIMReconcileApply = cloneSCIMManagedReconcileApply(p.SCIMReconcileApply)
	snapshot.OAuthAccountAccessTokenGeneration = p.OAuthAccountAccessTokenGeneration
	snapshot.SessionBearerSourceVersion = p.SessionBearerSourceVersion
	snapshot.CaptchaConfigurationSuccessor = p.CaptchaConfigurationSuccessor
	snapshot.MagicLinkRequestAcceptance = p.MagicLinkRequestAcceptance
	snapshot.PhoneSignupRequestAcceptance = p.PhoneSignupRequestAcceptance
	snapshot.OrganizationInvitationOrigin = cloneOrganizationInvitationOrigin(p.OrganizationInvitationOrigin)
	if p.Capability != nil {
		copy := *p.Capability
		snapshot.Capability = &copy
	}
	snapshot.Delivery = cloneDeliveryPlan(p.Delivery)
	snapshot.MagicLinkRegistration = cloneMagicLinkRegistrationPlan(p.MagicLinkRegistration)
	snapshot.PasskeyRegistration = clonePasskeyRegistrationPlan(p.PasskeyRegistration)
	snapshot.MFAContinuation = cloneMFAContinuationPlan(p.MFAContinuation)
	snapshot.MFACompletion = cloneMFACompletionPlan(p.MFACompletion)
	snapshot.CapabilityIssuance = cloneCapabilityIssuancePlan(p.CapabilityIssuance)
	snapshot.CaptchaEvidence = cloneCaptchaEvidencePlan(p.CaptchaEvidence)
	snapshot.OTP = cloneOTPPlan(p.OTP)
	feature := *p.Feature
	snapshot.Feature = &feature
	if p.RiskEvidence != nil {
		risk := *p.RiskEvidence
		snapshot.RiskEvidence = &risk
	}
	if p.CommandCounters != nil {
		counters := *p.CommandCounters
		snapshot.CommandCounters = &counters
	}
	if p.Lifecycle != nil {
		lifecycle := *p.Lifecycle
		snapshot.Lifecycle = &lifecycle
	}
	snapshot.Digest, err = FeaturePlanDigest(binding, claimFingerprint(c.keys.retained[c.keys.current], q.canonical), snapshot)
	if err != nil {
		return fail()
	}
	if snapshot.SubjectType == "" {
		return q, snapshot, nil, nil
	}
	admitted, err := c.registry.admitFeaturePlan(binding, claimFingerprint(c.keys.retained[c.keys.current], q.canonical), snapshot)
	if err != nil {
		return fail()
	}
	entry, _ := c.registry.selectFeatureOperation(*snapshot.Feature)
	// Pure native schema/policy validation must precede every transaction. The
	// adapter receives an owned snapshot, not the coordinator's frozen slices.
	if err := validateFeatureCommand(entry.contributor.(FeatureExecutionContributor), command, admitted.snapshot()); err != nil {
		return fail()
	}
	// A declared audit attribute's field must be present when required and
	// hold a value of its kind, refused here as invalid input before any
	// transaction.
	if _, err := declaredFeatureAuditValues(admitted.registry, admitted.feature, command); err != nil {
		return fail()
	}
	if admitted.counters != nil {
		for _, e := range admitted.contributors {
			if e.descriptor.Owner == "identity/risk/postgres" && validateCommandCounters(e.contributor.(CommandCounterContributor), command, *admitted.counters) != nil {
				return fail()
			}
		}
	}
	if admitted.captchaUse != nil {
		owner := captchaUseParticipant(admitted)
		if owner == nil || validateCaptchaUseCommand(owner, command, *admitted.captchaUse) != nil {
			return fail()
		}
	}
	return q, snapshot, admitted, nil
}
