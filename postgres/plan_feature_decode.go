package postgres

import (
	"bytes"
	"crypto/sha256"
	"math"

	identity "github.com/faustbrian/go-identity"
)

// Historical decoding conserves a frozen declaration. It does not consult the
// current registry or grant permission to reserve, execute or recover a feature.
func decodeFeaturePlan(binding identity.CommandBinding, fingerprint [32]byte, encoded []byte) (CommandPlan, error) {
	return decodeFeaturePlanMode(binding, fingerprint, encoded, false)
}

func decodeFeaturePlanMode(binding identity.CommandBinding, fingerprint [32]byte, encoded []byte, proofBase bool) (CommandPlan, error) {
	// Bound the supplied scope before any specialized decoder or descriptor
	// validation can allocate. Exact feature policy is still checked below.
	if len(binding.CommandID) > 22 || len(binding.TenantID) > 128 || len(binding.UserID) > 128 || len(binding.AnonymousFlowID) > 128 || len(binding.ActorID) > 128 || len(binding.ActorKind) > 128 || len(binding.OperationID) > 128 || len(binding.RecordID) > 128 || len(binding.PolicyID) > 128 || len(binding.SchemaID) > 128 || len(binding.CorrelationID) > 128 {
		return CommandPlan{}, identity.UnavailableError{}
	}
	if !proofBase && binding.SchemaID == currentAddressChangeConfirmationSchema {
		return decodeCurrentAddressChangeConfirmationPlan(binding, fingerprint, encoded)
	}
	if !proofBase && requiredPasswordChangeBinding(binding) {
		return decodeProtectedSingleProofPlan(binding, fingerprint, encoded)
	}
	bearer := sessionBearerRegistration(binding.OperationID, binding.SchemaID)
	bearerAuthorize := bearer == SessionBearerAuthorizeRegistration()
	bearerIssue := bearer == SessionBearerIssueRegistration()
	if bearerIssue && !proofBase {
		return decodeProtectedSingleProofPlan(binding, fingerprint, encoded)
	}
	if !proofBase && (binding.OperationID == oauthSessionTokenOperation().OperationID && binding.SchemaID == oauthSessionTokenOperation().SchemaID || binding.OperationID == SessionTransferConsumeRegistration().Operation.OperationID ||
		binding.OperationID == privacyDownloadPurpose || binding.SchemaID == PrivacyExportDownloadOperation().SchemaID) {
		return decodeProtectedSingleProofPlan(binding, fingerprint, encoded)
	}
	if !proofBase && binding.OperationID == ssoBreakGlassConsumeID {
		return decodeSSOBreakGlassConsumePlan(binding, fingerprint, encoded)
	}
	// No-effect Bulk User denials use the flat eight-field plan. Its canonical
	// round trip still rejects an ordinary User update without its envelope.
	if !proofBase && (len(encoded) == 0 || encoded[0] != 0xa8) && (binding.OperationID == "identity.scim.user-replace" || binding.OperationID == "identity.scim.user-patch") && binding.SchemaID == binding.OperationID+".native-v1" {
		return decodeSCIMUserUpdatePlan(binding, fingerprint, encoded)
	}
	denialSchema := binding.SchemaID == oauthCallbackDenialOperation().SchemaID || binding.SchemaID == anonymousOAuthCallbackDenialOperation().SchemaID
	if !proofBase && binding.OperationID == oauthCallbackDenialOperation().OperationID && denialSchema {
		return decodeOAuthCallbackDenialPlan(binding, fingerprint, encoded)
	}
	if !proofBase && binding.OperationID == ssoSAMLLogoutRelaySettlePurpose {
		return decodeSSOSAMLLogoutRelaySettlementPlan(binding, fingerprint, encoded)
	}
	if !proofBase {
		if op, selected := providerSigninBindingOperation(binding); selected && (op == OAuthProxyForwardOperation() || oneTapCallbackOperation(op) || op == identity.OAuthReauthenticationOperation() || ssoEnterpriseConsumptionOperation(op) || len(encoded) > 0 && encoded[0] == 0xa5) {
			return decodeProviderSigninConsumptionPlan(binding, fingerprint, encoded)
		}
	}
	// Only the new closed envelope selects verification decoding. Generic
	// descriptors have independent owners; an operation name alone cannot
	// capture their previously encoded history.
	if !proofBase && binding.OperationID == "identity.apikey.verify" && apiKeyVerificationEnvelope(encoded) {
		return decodeAPIKeyVerificationPlan(binding, fingerprint, encoded)
	}
	if !proofBase && binding.OperationID == passkeyRegistrationOperation().OperationID && binding.SchemaID == passkeyRegistrationOperation().SchemaID && len(encoded) > 0 && encoded[0] == 0xa3 {
		return decodePasskeyRegistrationPlan(binding, fingerprint, encoded)
	}
	if !proofBase && binding.OperationID == organizationInvitationSendOperation().OperationID && len(encoded) > 0 && encoded[0] == 0xa5 {
		return decodeOrganizationInvitationOrigin(binding, fingerprint, encoded)
	}
	if !proofBase && len(encoded) > 0 && encoded[0] == 0xa5 && binding.OperationID == "identity.email.verification-signin" {
		return decodeMFAContinuationPlanMode(binding, fingerprint, encoded, false)
	}
	if !proofBase && len(encoded) > 0 && encoded[0] == 0xa5 && binding.OperationID == "identity.phone.signin" && binding.SchemaID == phoneOTPMFAOperationDescriptor().SchemaID {
		return decodeMFAContinuationPlanMode(binding, fingerprint, encoded, false)
	}
	if !proofBase && len(encoded) > 0 && encoded[0] == 0xa5 && binding.OperationID == passkeyMFAPrimaryOperation().OperationID {
		return decodeMFAContinuationPlanMode(binding, fingerprint, encoded, false)
	}
	if !proofBase && len(encoded) > 0 && encoded[0] == 0xa5 && binding.OperationID == oauthMFAChallengePurpose {
		return decodeMFAContinuationPlanMode(binding, fingerprint, encoded, false)
	}
	if !proofBase && passwordMFAOrigin(binding.OperationID) != "" && len(encoded) > 0 && encoded[0] == 0xa5 {
		return decodePasswordMFAPlanMode(binding, fingerprint, encoded, false)
	}
	if !proofBase && mfaCompletionPurpose(binding.OperationID) && len(encoded) > 0 && encoded[0] == 0xa6 {
		return decodeMFACompletionPlan(binding, fingerprint, encoded)
	}
	if !proofBase && binding.OperationID == "identity.magic-link.consume" {
		return decodeMagicLinkConsumptionPlan(binding, fingerprint, encoded)
	}
	if !proofBase && (binding.OperationID == "identity.password.reset-complete" || binding.OperationID == identity.OTPPasswordResetOperation().OperationID || binding.OperationID == "identity.phone.password-reset-complete") {
		return decodeCredentialResetPlan(binding, fingerprint, encoded)
	}
	if !proofBase && binding.OperationID == "identity.organization.invitation.accept" {
		return decodeOrganizationInvitationConsumptionPlan(binding, fingerprint, encoded)
	}
	if !proofBase && validSSODomainEvidenceBinding(binding) && len(encoded) > 0 && encoded[0] == 0xa5 {
		return decodeProtectedSingleProofPlan(binding, fingerprint, encoded)
	}
	if !proofBase && binding.OperationID == "identity.anonymous.upgrade" && binding.SchemaID != anonymousUpgradePreparationOperation().SchemaID {
		return decodeAnonymousUpgradePlan(binding, fingerprint, encoded)
	}
	if len(encoded) > 0 && encoded[0] == 0xa5 {
		return decodeEmailVerificationPlan(binding, fingerprint, encoded)
	}
	if len(encoded) > 0 && encoded[0] == 0xa2 {
		return decodeSignupAcceptancePlan(binding, fingerprint, encoded)
	}
	if len(encoded) > 0 && encoded[0] == 0xa4 {
		return decodeIssuanceWrappedPlan(binding, fingerprint, encoded, decodeFeaturePlan, encodeFeaturePlan)
	}
	if len(encoded) > 0 && encoded[0] == 0xa3 {
		return decodeDeliveryWrappedPlan(binding, fingerprint, encoded, decodeFeaturePlan, encodeFeaturePlan)
	}
	fail := func() (CommandPlan, error) { return CommandPlan{}, identity.UnavailableError{} }
	if len(encoded) == 0 || len(encoded) > 65536 || fingerprint == ([32]byte{}) {
		return fail()
	}
	r := planReader{attributeReader: attributeReader{data: encoded}, ok: true}
	fields, ok := r.head(5)
	if !ok || fields != 7 && fields != 8 && fields != 9 && fields != 10 && fields != 11 {
		return fail()
	}
	if (bearerAuthorize || bearerIssue) && (fields != 9 || bearerAuthorize && proofBase) {
		return fail()
	}
	breakGlassIssue := (fields == 7 || fields == 8) && validSSOBreakGlassIssueBinding(binding)
	breakGlassConsume := fields == 8 && proofBase && validSSOBreakGlassConsumeBinding(binding)
	privacyDownloadIssue := fields == 8 && !proofBase && privacyDownloadIssuanceBinding(binding)
	privacyDownloadConsume := fields == 8 && proofBase && validPrivacyDownloadConsumptionBinding(binding)
	privacyCancellation := fields == 8 && !proofBase && privacyExportCancellationBinding(binding)
	auditExport := auditExportClaimed(binding.OperationID, binding.SchemaID)
	scimDryRun := scimManagedReconcileClaimed(binding.OperationID, binding.SchemaID)
	scimWithdrawal := scimManagedReconcileWithdrawalClaimed(binding.OperationID, binding.SchemaID)
	scimApply := scimManagedReconcileApplyClaimed(binding.OperationID, binding.SchemaID)
	if scimApply && (fields != 8 || proofBase || !validSCIMManagedReconcileApplyBinding(binding)) {
		return fail()
	}
	if scimWithdrawal && (fields != 8 || proofBase || !validSCIMManagedReconcileWithdrawalBinding(binding)) {
		return fail()
	}
	oauthTokenAccess := oauthAccountAccessTokenClaimed(binding.OperationID, binding.SchemaID)
	if oauthTokenAccess && (fields != 8 || proofBase || !validOAuthAccountAccessTokenBinding(binding)) {
		return fail()
	}
	if scimDryRun && (fields != 8 || proofBase || !validSCIMManagedReconcileDryRunBinding(binding)) {
		return fail()
	}
	if auditExport && (fields != 7 || proofBase || !validAuditExportBinding(binding)) {
		return fail()
	}
	r.key("audits")
	count, ok := r.head(4)
	// Check the untrusted array count before allocating or narrowing it.
	if !r.ok || !ok || count == 0 || count > 64 {
		return fail()
	}
	p := CommandPlan{Audits: make([]AuditPlan, int(count))}
	for i := range p.Audits {
		a := &p.Audits[i]
		if fields >= 8 || breakGlassIssue || auditExport {
			r.expect(5, 10)
		} else {
			r.expect(5, 9)
		}
		r.key("required")
		r.consume(cborBool(true))
		a.Required = true
		r.key("event_type")
		a.EventType = r.string(128)
		r.key("event_index")
		a.EventIndex = uint16(r.number(math.MaxUint16))
		r.key("binding_digest")
		r.digest(&a.BindingDigest)
		r.key("schema_version")
		a.SchemaVersion = uint32(r.number(math.MaxUint32))
		if fields >= 8 || breakGlassIssue || auditExport {
			r.key("retention_class")
			a.RetentionClass = r.string(9)
		}
		r.key("max_record_bytes")
		a.MaxRecordBytes = uint32(r.number(math.MaxUint32))
		r.key("max_aggregate_bytes")
		a.MaxAggregateBytes = uint32(r.number(math.MaxUint32))
		r.key("required_record_count")
		a.RequiredRecordCount = uint16(r.number(math.MaxUint16))
		r.key("retention_policy_version")
		a.RetentionPolicyVersion = r.number(math.MaxUint64)
	}
	r.key("binding")
	r.consume(cborMap(commandScope(binding)))
	r.key("feature")
	featureFields, featureOK := r.head(5)
	if !featureOK || featureFields < 6 || featureFields > 8 {
		return fail()
	}
	f := &FeatureRegistration{}
	r.key("owner")
	f.Operation.Owner = r.string(128)
	r.key("schema_id")
	f.Operation.SchemaID = r.string(128)
	r.key("contributor")
	f.Contributor = readFeaturePlanContributor(&r)
	r.key("operation_id")
	f.Operation.OperationID = r.string(128)
	r.key("schema_version")
	f.Operation.SchemaVersion = uint32(r.number(math.MaxUint32))
	// Canonical key order places the optional version policy before record
	// and subject requirements. Omission preserves existing plan bytes; the
	// final re-encode rejects explicit zero, unknown or duplicate policies.
	if bytes.HasPrefix(r.data, cborText("version_policy")) {
		r.key("version_policy")
		f.Operation.VersionPolicy = identity.FeatureVersionPolicy(r.number(math.MaxUint8))
		featureFields--
	}
	if featureFields != 6 && featureFields != 7 {
		return fail()
	}
	r.key("record_requirement")
	f.Operation.RecordRequirement = identity.FeatureRecordRequirement(r.number(math.MaxUint8))
	if featureFields == 7 {
		r.key("subject_requirement")
		f.Operation.SubjectRequirement = identity.FeatureSubjectRequirement(r.number(math.MaxUint8))
	}
	p.Feature = f
	r.key("profile")
	counterProfile := false
	captchaProfile := false
	captchaUseProfile := false
	otpProfile := false
	denialOnly := false
	if bearerAuthorize || bearerIssue {
		profile := sessionBearerAuthorizeProfile
		if bearerIssue {
			profile = sessionBearerIssueBaseProfile
		}
		r.consume(cborText(profile))
		counterProfile = true
	} else if fields >= 9 {
		profile := r.string(64)
		counterProfile = profile == "identity-feature-command-counters-v1"
		captchaProfile = profile == "identity-feature-captcha-replay-v1"
		captchaUseProfile = profile == "identity-feature-captcha-use-v1"
		otpProfile = profile == "identity-feature-otp-attempt-v1"
		if !counterProfile && !captchaProfile && !captchaUseProfile && !otpProfile && profile != "identity-feature-risk-plan-v1" || fields == 10 && !captchaUseProfile && !otpProfile || fields == 11 && !otpProfile {
			return fail()
		}
	} else if scimWithdrawal {
		r.consume(cborText(scimManagedReconcileWithdrawalProfile))
	} else if scimApply {
		r.consume(cborText(scimManagedReconcileApplyProfile))
	} else if scimDryRun {
		r.consume(cborText(scimManagedReconcileDryRunProfile))
	} else if oauthTokenAccess {
		r.consume(cborText(oauthAccountAccessTokenProfile))
	} else if auditExport {
		r.consume(cborText(auditExportProfile))
	} else if privacyDownloadIssue {
		r.consume(cborText(privacyDownloadIssuanceProfile))
	} else if privacyDownloadConsume {
		r.consume(cborText(privacyDownloadConsumptionBaseProfile))
	} else if privacyCancellation {
		r.consume(cborText(privacyExportCancellationProfile))
	} else if breakGlassConsume {
		r.consume(cborText(ssoBreakGlassConsumeBaseProfile))
	} else if breakGlassIssue {
		if fields == 8 {
			r.consume(cborText(ssoBreakGlassIssueVersionedProfile))
		} else {
			r.consume(cborText(ssoBreakGlassIssueProfile))
		}
	} else if fields == 8 {
		profile := r.string(64)
		denialOnly = profile == scimBulkDenialProfile
		p.CaptchaConfigurationSuccessor = profile == captchaConfigurationSuccessorProfile
		if !denialOnly && !p.CaptchaConfigurationSuccessor && profile != "identity-feature-plan-v2" {
			return fail()
		}
	} else {
		r.consume(cborText("identity-feature-plan-v1"))
	}
	if denialOnly {
		r.key("denial_code")
		p.SCIMBulkDenial = FeatureFailureCode(r.number(math.MaxUint8))
	} else if !breakGlassIssue && !breakGlassConsume && !privacyDownloadIssue && !privacyDownloadConsume && !privacyCancellation && !auditExport && !scimDryRun && !scimWithdrawal && !scimApply && !oauthTokenAccess && !bearerAuthorize && !bearerIssue {
		r.key("lifecycle")
		lifeFields := uint64(4)
		if f.Operation == identity.CaptchaSiteDisableOperation() || f.Operation == identity.CaptchaSiteConfigurationChangeOperation() || f.Operation == identity.CaptchaSiteSecretRotateOperation() || f.Operation == identity.HIBPCacheResetOperation() || f.Operation == identity.HIBPConfigurationChangeOperation() || f.Operation == CanonicalSessionRevokeOneRegistration().Operation || f.Operation == CanonicalSessionRevokeFamilyRegistration().Operation || f.Operation == identity.RiskPolicyChangeOperation() {
			lifeFields = 5
		}
		r.expect(5, lifeFields)
		l := &LifecyclePlan{}
		r.key("event_type")
		l.EventType = r.string(128)
		r.key("event_index")
		l.EventIndex = uint16(r.number(math.MaxUint16))
		r.key("after_version")
		l.AfterVersion = r.number(math.MaxUint64)
		r.key("before_version")
		l.BeforeVersion = r.number(math.MaxUint64)
		if lifeFields == 5 {
			r.key("canonical_event_id")
			l.CanonicalEventID = identity.LifecycleEventID(r.string(22))
		}
		p.Lifecycle = l
	}
	if scimWithdrawal {
		r.key("withdrawal")
		r.expect(5, 3)
		w := &SCIMManagedReconcileWithdrawalPlan{}
		r.key("parent")
		w.ParentCommandID = identity.CommandID(r.string(22))
		r.key("version")
		w.ContributionVersion = r.number(math.MaxUint64 - 1)
		r.key("commitment")
		r.digest(&w.Commitment)
		p.SCIMManagedReconcileWithdrawal = w
	}
	r.key("fingerprint")
	r.consume(cborBytes(fingerprint[:]))
	if otpProfile {
		r.key("otp_attempt")
		p.OTP = readOTPPlan(&r)
	}
	r.key("contributors")
	contributors := 4
	if denialOnly || breakGlassIssue || breakGlassConsume || privacyDownloadIssue || privacyDownloadConsume || privacyCancellation || auditExport || scimDryRun || scimWithdrawal || scimApply || oauthTokenAccess {
		contributors = 3
	}
	if otpProfile {
		if p.Feature.Contributor != otpDescriptor() {
			contributors++
		}
		if fields >= 10 {
			contributors++
		}
	} else if fields >= 9 && !captchaProfile && !bearerAuthorize && !bearerIssue {
		contributors = 5
	}
	if auditRetentionOwnedSelected(p.Feature) || auditExport {
		contributors--
	}
	if p.Feature != nil && passwordCompromiseCascadeSelected(p.Feature.Operation) {
		// A compromise plan carries its consumer contributors after the base
		// roles; their number comes from the stored list itself, bounded by the
		// registry size. Re-encoding below proves the exact shape, and the
		// coordinator checks each consumer against the registry by name.
		n, ok := r.head(4)
		if !ok || n < uint64(contributors) || n > 64 {
			r.ok = false
		} else {
			contributors = int(n)
		}
	} else {
		r.expect(4, uint64(contributors))
	}
	for range contributors {
		p.Contributors = append(p.Contributors, readFeaturePlanContributor(&r))
	}
	if fields >= 8 || breakGlassIssue || auditExport {
		r.key("subject_type")
		p.SubjectType = r.string(96)
		if p.SubjectType == "" {
			return fail()
		}
	}
	if scimApply {
		r.key("apply_preparation")
		r.expect(5, 6)
		a := &SCIMManagedReconcileApplyPlan{}
		r.key("child_user")
		a.ChildUserID = identity.UserID(r.string(22))
		r.key("organization")
		a.OrganizationID = r.string(22)
		r.key("child_command")
		a.ChildCommandID = identity.CommandID(r.string(22))
		r.key("child_resource")
		a.ChildResourceID = r.string(22)
		r.key("candidate_digest")
		r.digest(&a.CandidateDigest)
		r.key("connection_version")
		a.ConnectionVersion = r.number(math.MaxUint64)
		p.SCIMReconcileApply = a
	}
	if (breakGlassIssue || breakGlassConsume) && fields == 8 {
		r.key("policy_version")
		p.SSOBreakGlassPolicyVersion = r.number(math.MaxUint64 - 1)
	}
	if bearerAuthorize || bearerIssue {
		r.key("source_version")
		p.SessionBearerSourceVersion = r.number(math.MaxUint64)
	}
	if privacyDownloadIssue || privacyDownloadConsume {
		r.key("publication_generation")
		p.PrivacyExportDownloadGeneration = r.number(math.MaxUint64)
	}
	if privacyCancellation {
		r.key("cancel_version")
		p.PrivacyExportCancellationVersion = r.number(math.MaxUint64)
	}
	if scimDryRun {
		r.key("connection_version")
		p.SCIMReconcileDryRunVersion = r.number(math.MaxUint64)
	}
	if oauthTokenAccess {
		r.key("vault_generation")
		p.OAuthAccountAccessTokenGeneration = r.number(math.MaxUint64)
	}
	if captchaUseProfile || otpProfile {
		tail := fields - 8
		if otpProfile {
			tail--
		}
		for range tail {
			switch r.string(32) {
			case "captcha_evidence":
				if p.CaptchaEvidence != nil {
					return fail()
				}
				p.CaptchaEvidence = readCaptchaEvidencePlan(&r)
			case "risk_evidence":
				if !otpProfile && fields != 10 || p.RiskEvidence != nil {
					return fail()
				}
				p.RiskEvidence = readRiskPlan(&r)
			case "command_counters":
				if !otpProfile && fields != 10 || p.CommandCounters != nil {
					return fail()
				}
				r.expect(5, 2)
				p.CommandCounters = &CommandCounterPlan{}
				r.key("fingerprint")
				r.digest(&p.CommandCounters.Fingerprint)
				r.key("policy_version")
				p.CommandCounters.PolicyVersion = r.number(math.MaxUint64)
			default:
				return fail()
			}
		}
		if captchaUseProfile && p.CaptchaEvidence == nil {
			return fail()
		}
	} else if fields == 9 || bearerAuthorize || bearerIssue {
		if captchaProfile {
			r.key("captcha_replay")
			r.consume(cborBool(true))
			p.CaptchaReplayReservation = true
		} else if counterProfile {
			r.key("command_counters")
			r.expect(5, 2)
			p.CommandCounters = &CommandCounterPlan{}
			r.key("fingerprint")
			r.digest(&p.CommandCounters.Fingerprint)
			r.key("policy_version")
			p.CommandCounters.PolicyVersion = r.number(math.MaxUint64)
		} else {
			r.key("risk_evidence")
			p.RiskEvidence = readRiskPlan(&r)
		}
	}
	if !r.ok || len(r.data) != 0 {
		return fail()
	}
	canonical, err := encodeFeaturePlanMode(binding, fingerprint, p, proofBase)
	// One encoder owns semantic bounds; byte equality also rejects nonminimal
	// lengths/integers, alternate keys/order and unsupported representations.
	if err != nil || !bytes.Equal(canonical, encoded) {
		return fail()
	}
	p.Digest = sha256.Sum256(encoded)
	return p, nil
}

func readFeaturePlanContributor(r *planReader) ContributorDescriptor {
	r.expect(5, 3)
	r.key("owner")
	d := ContributorDescriptor{Owner: r.string(128)}
	r.key("version")
	d.Version = uint32(r.number(math.MaxUint32))
	r.key("contract_id")
	d.ContractID = r.string(256)
	return d
}
