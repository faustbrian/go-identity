package postgres

import identity "github.com/faustbrian/go-identity"

// FeatureContributor optionally declares the compile-time storage-neutral
// operations owned by a durable adapter. FeatureOperations must be a pure,
// bounded local method returning 1..64 stable descriptors; no I/O, hooks or
// runtime-generated request identities are allowed. Construction reads it once
// and owns a copy. Each descriptor's Owner plus "/postgres" must exactly equal
// the contributor's adapter Owner, except the closed username signup/signin
// profiles also admit the exact existing identity/password/postgres participant.
// Closed phone/password-signin v1 exclusively selects that password participant;
// a generic same-owner declaration cannot override this profile's native owner.
// Closed phone SMS-code signin v1 instead selects the existing OTP participant.
// All supported schema versions of an operation
// belong to one exact contributor identity. A schema may declare distinct user
// and anonymous-flow subjects; duplicates within either namespace are invalid.
// Declaration is not authorization,
// an executable command codec, transaction authority or a phase implementation.
// Phase capabilities remain separately typed and coordinator-owned.
type FeatureContributor interface {
	Contributor
	FeatureOperations() []identity.FeatureOperation
}

// FeatureRegistration binds a feature schema to one exact registered adapter.
// Its scalar fields are copied during composition. It grants no registry,
// transaction or execution authority; use only the registry's frozen projection
// for trusted composition, not request-supplied descriptors or HTTP discovery.
type FeatureRegistration struct {
	// Contributor is the exact adapter owner, contract ID and contract version.
	Contributor ContributorDescriptor
	// Operation is the exact core owner, operation, schema and record policy.
	Operation identity.FeatureOperation
}

type featureOperationKey struct {
	operation, schema string
	version           uint32
	subject           identity.FeatureSubjectRequirement
}

func featureKey(d identity.FeatureOperation) featureOperationKey {
	return featureOperationKey{operation: d.OperationID, schema: d.SchemaID, version: d.SchemaVersion, subject: d.SubjectRequirement}
}

// FeatureOperations returns an owned copy in contributor/declaration order.
// Nil/zero registries and legacy contributors declare no features. No method on
// a contributor is called. Concurrent reads are supported; changing the result
// cannot change registry admission. A declaration is not runtime readiness,
// enabled HTTP discovery or evidence of an implemented execution phase.
func (r *ContributorRegistry) FeatureOperations() []FeatureRegistration {
	if r == nil || r.state == nil {
		return nil
	}
	return append([]FeatureRegistration(nil), r.state.features...)
}

// Only trusted coordinator preparation can select this registered identity.
// The complete descriptor (including record and version policy) must match,
// not its name. One schema cannot register competing version policies.
func (r *ContributorRegistry) selectFeatureOperation(p FeatureRegistration) (registeredContributor, error) {
	if r == nil || r.state == nil || p.Operation.Validate() != nil {
		return registeredContributor{}, invalidRegistry()
	}
	i, exists := r.state.featureByKey[featureKey(p.Operation)]
	if !exists || r.state.features[i] != p {
		return registeredContributor{}, invalidRegistry()
	}
	return r.state.entries[r.state.featureOwner[p.Operation.OperationID]], nil
}

func (s *contributorRegistryState) registerFeatures(index int) error {
	entry := s.entries[index]
	feature, ok := entry.contributor.(FeatureContributor)
	if !ok {
		return nil
	}
	operations := feature.FeatureOperations()
	if len(operations) == 0 || len(operations) > 64 || len(operations) > 1024-len(s.features) {
		return invalidRegistry()
	}
	for _, operation := range operations {
		if operation.Validate() != nil || !featureContributorOwns(entry.descriptor, operation) {
			return invalidRegistry()
		}
		if operation == SSOBreakGlassConsumeOperation() {
			if _, ok := entry.contributor.(SSOBreakGlassConsumptionContributor); !ok {
				return invalidRegistry()
			}
		}
		key := featureKey(operation)
		if _, exists := s.featureByKey[key]; exists {
			return invalidRegistry()
		}
		if owner, exists := s.featureOwner[operation.OperationID]; exists && owner != index {
			return invalidRegistry()
		}
		if declarer, declares := entry.contributor.(FeatureAuditAttributeContributor); declares {
			attrs := declarer.FeatureAuditAttributes(operation)
			if !validFeatureAuditAttributes(attrs) {
				return invalidRegistry()
			}
			if len(attrs) != 0 {
				s.featureAuditAttributes[key] = append([]FeatureAuditAttribute(nil), attrs...)
			}
		}
		s.featureOwner[operation.OperationID] = index
		s.featureByKey[key] = len(s.features)
		s.features = append(s.features, FeatureRegistration{Contributor: entry.descriptor, Operation: operation})
	}
	return nil
}

// reservedRecordFeatures are the record features whose operation ID and
// schema no other subject, owner or contract may claim.
func reservedRecordFeatures() []FeatureRegistration {
	return []FeatureRegistration{RiskPolicyChangeRegistration(), HIBPConfigurationChangeRegistration(), HIBPCacheResetRegistration(),
		CaptchaSiteSecretRotateRegistration(), CaptchaSiteConfigurationChangeRegistration(), CaptchaSiteDisableRegistration()}
}

// reservedRecordFeature returns the reserved registration whose operation ID
// or schema op claims.
func reservedRecordFeature(op identity.FeatureOperation) (FeatureRegistration, bool) {
	for _, r := range reservedRecordFeatures() {
		if op.OperationID == r.Operation.OperationID || op.SchemaID == r.Operation.SchemaID {
			return r, true
		}
	}
	return FeatureRegistration{}, false
}

func oauthSessionTokenOperation() identity.FeatureOperation {
	return identity.FeatureOperation{Owner: "oauth-server/oidc", OperationID: "identity.oauth-server.session-token", SchemaID: "identity.oauth-server.session-token.native-session-access-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
}

func oauthSessionTokenPrepareOperation() identity.FeatureOperation {
	return identity.FeatureOperation{Owner: "oauth-server/oidc", OperationID: "identity.oauth-server.session-token-prepare", SchemaID: "identity.oauth-server.session-token-prepare.native-session-access-proof-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
}

// SessionTransferGenerateRegistration selects the native session owner for a
// self-user transfer request against an exact source session. Registration is
// not authentication or permission to issue a capability.
func SessionTransferGenerateRegistration() FeatureRegistration {
	return FeatureRegistration{
		Operation:   identity.FeatureOperation{Owner: "identity/session", OperationID: "identity.session.transfer-generate", SchemaID: "session-transfer-generate", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired},
		Contributor: ContributorDescriptor{Owner: "identity/session/postgres", ContractID: "identity.session.transfer", Version: 1},
	}
}

// SessionTransferConsumeRegistration selects the native owner for a
// proof-authenticated self-user transition from an exact original session.
// The registration is not admission to the source session or target flow.
func SessionTransferConsumeRegistration() FeatureRegistration {
	return FeatureRegistration{
		Operation:   identity.FeatureOperation{Owner: "identity/session", OperationID: "identity.session.transfer-consume", SchemaID: "session-transfer-consume", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired},
		Contributor: ContributorDescriptor{Owner: "identity/session/postgres", ContractID: "identity.session.transfer-consumption", Version: 1},
	}
}

// Username and phone own their workflows, not another password proof engine. Keep
// this exception to the exact existing adapter and closed paired-custody tuples;
// no arbitrary cross-owner operation, schema or future version is admitted.
func featureContributorOwns(d ContributorDescriptor, op identity.FeatureOperation) bool {
	// Email-code recovery composes OTP with the existing password writer; its
	// catalog namespace must not grant an ordinary OTP adapter replacement authority.
	if op.OperationID == identity.OTPPasswordResetOperation().OperationID || op.SchemaID == identity.OTPPasswordResetOperation().SchemaID {
		return op == identity.OTPPasswordResetOperation() && d == (ContributorDescriptor{Owner: "identity/password/postgres", ContractID: "identity.password", Version: 1})
	}
	if op.SchemaID == identity.OTPPasswordResetRequestOperation().SchemaID {
		return op == identity.OTPPasswordResetRequestOperation() && d == (ContributorDescriptor{Owner: "identity/password/postgres", ContractID: "identity.password", Version: 1})
	}
	apply := SCIMManagedReconcileApplyRegistration()
	if scimManagedReconcileApplyClaimed(op.OperationID, op.SchemaID) || d == apply.Contributor {
		selected := FeatureRegistration{Operation: op, Contributor: d}
		return scimManagedReconcileApplySelected(&selected)
	}
	withdrawal := SCIMManagedReconcileWithdrawalRegistration()
	if scimManagedReconcileWithdrawalClaimed(op.OperationID, op.SchemaID) || d == withdrawal.Contributor {
		return op == withdrawal.Operation && d == withdrawal.Contributor
	}
	// The organization deletion closure ID and schema are reserved: no other
	// subject, owner or contract can claim them as an ordinary feature.
	if closure := OrganizationDeletionCloseRegistration(); op.OperationID == closure.Operation.OperationID || op.SchemaID == closure.Operation.SchemaID {
		return op == closure.Operation && d == closure.Contributor
	}
	// The risk policy, HIBP and captcha site record features are reserved
	// the same way: their IDs and schemas belong to their exact registration.
	if reserved, claimed := reservedRecordFeature(op); claimed {
		return op == reserved.Operation && d == reserved.Contributor
	}
	if op.SubjectRequirement == identity.FeatureSubjectRecord {
		return recordFeatureEvent(FeatureRegistration{Operation: op, Contributor: d}) != ""
	}
	if r := sessionBearerRegistration(op.OperationID, op.SchemaID); r != (FeatureRegistration{}) ||
		d == SessionBearerAuthorizeRegistration().Contributor || d == SessionBearerIssueRegistration().Contributor {
		return op == r.Operation && d == r.Contributor
	}
	if oauthAccountAccessTokenClaimed(op.OperationID, op.SchemaID) {
		registration := OAuthAccountAccessTokenRegistration()
		return op == registration.Operation && d == registration.Contributor
	}
	if signup := PhoneSignupSendRegistration(); op.SchemaID == signup.Operation.SchemaID {
		return op == signup.Operation && d == signup.Contributor
	}
	if signup := PhoneSignupVerifyRegistration(); op.SchemaID == signup.Operation.SchemaID {
		return op == signup.Operation && d == signup.Contributor
	}
	firstPassword := FirstPasswordRegistration()
	oauthFirstPassword := OAuthFirstPasswordRegistration()
	if op.OperationID == firstPassword.Operation.OperationID || op.SchemaID == firstPassword.Operation.SchemaID || op.SchemaID == oauthFirstPassword.Operation.SchemaID {
		return op == firstPassword.Operation && d == firstPassword.Contributor || op == oauthFirstPassword.Operation && d == oauthFirstPassword.Contributor
	}
	if privacyArchiveHoldClaimed(op.OperationID, op.SchemaID) {
		r := FeatureRegistration{Contributor: d, Operation: op}
		return privacyArchiveHoldSelected(&r)
	}
	if op.OperationID == auditRetentionPolicyUpdateID || op.SchemaID == auditRetentionPolicyUpdateSchema {
		registration := AuditRetentionPolicyUpdateRegistration()
		return op == registration.Operation && d == registration.Contributor
	}
	if auditRetentionLegalHoldClaimed(op.OperationID, op.SchemaID) {
		r := FeatureRegistration{Contributor: d, Operation: op}
		return auditRetentionOwnedSelected(&r)
	}
	if auditExportClaimed(op.OperationID, op.SchemaID) {
		registration := AuditExportRegistration()
		return op == registration.Operation && d == registration.Contributor
	}
	if op.OperationID == privacyExportCancellationID {
		r := PrivacyExportCancellationRegistration()
		return op == r.Operation && d == r.Contributor
	}
	if op.OperationID == privacyDownloadIssuanceID {
		return op == PrivacyExportDownloadIssuanceOperation() && d == PrivacyExportDownloadIssuanceDescriptor()
	}
	if op.OperationID == privacyDownloadPurpose {
		return op == PrivacyExportDownloadOperation() && d == PrivacyExportDownloadDescriptor()
	}
	if op.OperationID == ssoBreakGlassIssueID {
		return op == SSOBreakGlassIssueOperation() && d == SSOBreakGlassIssueDescriptor()
	}
	if op.OperationID == ssoBreakGlassConsumeID {
		return op == SSOBreakGlassConsumeOperation() && d == SSOBreakGlassConsumeDescriptor()
	}
	if op.OperationID == oauthProxyForwardPurpose {
		return op == OAuthProxyForwardOperation() && d == OAuthProxyForwardDescriptor()
	}
	if op.OperationID == oauthProxyStartPurpose {
		return op == OAuthProxyStartOperation() && d == OAuthProxyStartDescriptor()
	}
	if op.OperationID == oauthProxyRetirementOperation {
		return op == OAuthProxyOriginRetirementOperation() && d == OAuthProxyOriginRetirementDescriptor()
	}
	if op.OperationID == oneTapRetirementOperation {
		return op == OneTapOriginRetirementOperation() && d == OneTapOriginRetirementDescriptor()
	}
	if op.OperationID == oneTapStartPurpose {
		return oneTapStartOperation(op) && d == oneTapStartDescriptor()
	}
	if op.OperationID == oneTapCallbackPurpose {
		return oneTapCallbackOperation(op) && d == oneTapCallbackDescriptor()
	}
	if op.OperationID == scimBulkInvalidChildID {
		return op == SCIMBulkInvalidChildOperation() && d == scimUserCreationDescriptor()
	}
	// OIDC owns protocol validation; SSO PostgreSQL owns this exact native
	// callback transition in the identity coordinator's Work.
	if op.OperationID == ssoOIDCSigninPurpose {
		return ssoOIDCConsumptionOperation(op) && d == ssoOIDCSigninDescriptor()
	}
	if op.OperationID == ssoOAuth2SigninPurpose {
		return op == SSOOAuth2SigninOperation() && d == ssoOAuth2SigninDescriptor()
	}
	if op.OperationID == ssoSAMLSigninPurpose {
		return op == SSOSAMLSigninOperation() && d == ssoSAMLSigninDescriptor()
	}
	if op.OperationID == ssoSAMLIDPConfirmationPurpose {
		return op == SSOSAMLIDPConfirmationOperation() && d == ssoSAMLIDPConfirmationDescriptor()
	}
	if op.OperationID == ssoSAMLIDPArrivalPurpose {
		return op == SSOSAMLIDPArrivalOperation() && d == ssoSAMLIDPArrivalDescriptor()
	}
	if op.OperationID == ssoEnterpriseGrantRefreshPurpose {
		return op == SSOEnterpriseGrantRefreshOperation() && d == ssoEnterpriseGrantRefreshDescriptor()
	}
	if op.OperationID == oauthLogoutStartPurpose {
		return op == OAuthLogoutStartOperation() && d == OAuthLogoutStartDescriptor()
	}
	if op.OperationID == oauthLogoutCompletePurpose {
		return op == OAuthLogoutCompleteOperation() && d == OAuthLogoutCompleteDescriptor()
	}
	if op.OperationID == oauthMFAChallengePurpose {
		return op == OAuthMFAChallengeOperation() && d == OAuthMFAChallengeDescriptor()
	}
	if op.OperationID == ssoOIDCLogoutPurpose {
		return op == SSOOIDCLogoutOperation() && d == SSOOIDCLogoutDescriptor()
	}
	if op.OperationID == ssoOIDCLogoutCompletePurpose {
		return op == SSOOIDCLogoutCompleteOperation() && d == SSOOIDCLogoutCompleteDescriptor()
	}
	if op.OperationID == ssoSAMLLogoutStartPurpose {
		return op == SSOSAMLLogoutStartOperation() && d == SSOSAMLLogoutStartDescriptor()
	}
	if op.OperationID == ssoSAMLIDPLogoutPurpose {
		return op == SSOSAMLIDPLogoutOperation() && d == SSOSAMLIDPLogoutDescriptor()
	}
	if op.OperationID == ssoSAMLLogoutRelayIssuePurpose {
		return op == SSOSAMLLogoutRelayIssueOperation() && d == SSOSAMLLogoutRelayIssueDescriptor()
	}
	if op.OperationID == ssoSAMLLogoutRelaySettlePurpose {
		return op == SSOSAMLLogoutRelaySettlementOperation() && d == SSOSAMLLogoutRelaySettlementDescriptor()
	}
	// A SCIM schema alias must not skip its mandatory kernel creation effect.
	if op.OperationID == "identity.scim.user-create" {
		return op == scimUserCreationOperation() && d == scimUserCreationDescriptor()
	}
	if op.OperationID == "identity.scim.user-replace" || op.OperationID == "identity.scim.user-patch" {
		return scimUserUpdateSelected(op) && d == scimUserCreationDescriptor()
	}
	// The device child owns RFC8628 semantics, while the existing OAuth native
	// participant owns client, consent and token mutations in the same Work.
	// Freeze each exact schema/subject mode; no cross-owner family wildcard.
	switch op.OperationID {
	case "identity.oauth-server.device-authorize", "identity.oauth-server.device-token", "identity.oauth-server.device-approve", "identity.oauth-server.device-deny":
		expected := identity.FeatureOperation{Owner: "oauth-server/device", OperationID: op.OperationID, SchemaID: op.OperationID + ".native-device-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
		if op.OperationID == "identity.oauth-server.device-authorize" || op.OperationID == "identity.oauth-server.device-token" {
			expected.SubjectRequirement = identity.FeatureSubjectAnonymousFlow
		}
		return op == expected && d == (ContributorDescriptor{Owner: "oauth-server/postgres", ContractID: "identity.oauth-server", Version: 1})
	}
	// The OIDC child owns logout protocol semantics; the existing OAuth native
	// participant composes its session-owned effect. Admit only this closed
	// tuple, not arbitrary child operations or a second native authority.
	if op.OperationID == "identity.oauth-server.end-session" {
		return op == (identity.FeatureOperation{Owner: "oauth-server/oidc", OperationID: "identity.oauth-server.end-session", SchemaID: "identity.oauth-server.end-session.native-rp-logout-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}) && d == (ContributorDescriptor{Owner: "oauth-server/postgres", ContractID: "identity.oauth-server", Version: 1})
	}
	// SI-10 keeps private session access distinct from standard token exchange;
	// only the existing OAuth native participant may compose this OIDC tuple.
	if op.OperationID == "identity.oauth-server.session-token" {
		return op == oauthSessionTokenOperation() && d == (ContributorDescriptor{Owner: "oauth-server/postgres", ContractID: "identity.oauth-server", Version: 1})
	}
	if op.OperationID == "identity.oauth-server.session-token-prepare" {
		return op == oauthSessionTokenPrepareOperation() && d == (ContributorDescriptor{Owner: "oauth-server/postgres", ContractID: "identity.oauth-server", Version: 1})
	}
	transfer := SessionTransferGenerateRegistration()
	if op.OperationID == transfer.Operation.OperationID || op.SchemaID == transfer.Operation.SchemaID {
		return op == transfer.Operation && d == transfer.Contributor
	}
	redemption := SessionTransferConsumeRegistration()
	if op.OperationID == redemption.Operation.OperationID || op.SchemaID == redemption.Operation.SchemaID {
		return op == redemption.Operation && d == redemption.Contributor
	}
	if accountSet := sessionAccountSetRegistration(op); accountSet != (FeatureRegistration{}) || d == sessionAccountSetDescriptor() {
		return op == accountSet.Operation && d == accountSet.Contributor
	}
	// Anonymous creation can mutate kernel rows only through the closed owning
	// seam. A schema alias must not bypass its creation/commit/recovery guards.
	if op.OperationID == "identity.anonymous.signin" {
		return op == anonymousCreationOperation() && d == anonymousCreationDescriptor()
	}
	if op.OperationID == "identity.anonymous.delete" {
		return op == anonymousDisposalOperation() && d == anonymousCreationDescriptor()
	}
	if op.OperationID == "identity.anonymous.expire" {
		return op == anonymousExpiryDisposalOperation() && d == anonymousCreationDescriptor()
	}
	if op.OperationID == "identity.anonymous.upgrade" {
		return (op == anonymousUpgradeOperation() || op == anonymousUpgradePreparationOperation()) && d == anonymousCreationDescriptor()
	}
	// Phone recovery must retain the existing password/reset material writer;
	// neither a same-owner alias nor a future schema can omit its typed phases.
	if op.OperationID == "identity.phone.password-reset-complete" {
		return op == phonePasswordResetOperation() && d == (ContributorDescriptor{Owner: "identity/password/postgres", ContractID: "identity.password", Version: 1})
	}
	// A schema alias must not turn this issuance/supersession operation into
	// a generic feature without its typed grant, delivery and audit phases.
	if op.OperationID == organizationInvitationResendOperation().OperationID {
		return op == organizationInvitationResendOperation() && d == organizationInvitationDescriptor()
	}
	// Reserve the operation before generic same-owner registration. An unknown
	// schema must not skip the typed replacement/OTP/cascade path and report
	// success as a generic feature with no identifier mutation.
	if op.OperationID == "identity.phone.update" {
		return op == phoneChangeOperation() && d == (ContributorDescriptor{Owner: "identity/phone/postgres", ContractID: "identity.phone", Version: 1})
	}
	// Phone owns this workflow, but the existing OTP participant exclusively
	// owns its counted attempt and consuming transaction. Do not admit a second
	// phone storage engine or a generic cross-owner delegation.
	if op.Owner == "identity/phone" && op.OperationID == "identity.phone.signin" {
		return op.SchemaID == "identity.phone.signin.native-v1" && op.SchemaVersion == 1 && op.RecordRequirement == identity.FeatureRecordOmitted &&
			d == (ContributorDescriptor{Owner: "identity/otp/postgres", ContractID: "identity.otp.store", Version: 1})
	}
	// This closed phone profile reuses password's verifier and transaction
	// participant. A generic same-owner registration must not replace it.
	if op.Owner == "identity/phone" && passwordSigninOperation(op) {
		return d == (ContributorDescriptor{Owner: "identity/password/postgres", ContractID: "identity.password", Version: 1})
	}
	if d.Owner == op.Owner+"/postgres" {
		return true
	}
	return op.Owner == "identity/username" && (passwordRegistrationOperation(op) || passwordSigninOperation(op)) && d == (ContributorDescriptor{Owner: "identity/password/postgres", ContractID: "identity.password", Version: 1})
}
