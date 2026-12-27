package postgres

import (
	"bytes"
	"context"
	"crypto/sha256"
	"time"

	"github.com/faustbrian/go-audit"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

// FeatureExecutionContributor is the native feature execution
// participant. Registration remains immutable; only the coordinator invokes
// ApplyFeature and recovery. ValidateFeatureCommand is a pure bounded local
// operation, validating every native field, declared security action, subject
// kind and transition before reservation. No request-generated callbacks, IO,
// mutation of the supplied plan, hooks or private transactions are permitted.
// ApplyFeature receives the sole generation-bound Work, performs current
// authority/optimistic checks and its owned mutation, and returns a provisional
// primary-record receipt. It must not stage audit/lifecycle, close or retain Work,
// mutate kernel-owned tables, perform network IO, or return secret material.
// The coordinator stages the declared effects and establishes durability.
// Closed API-key verification invokes APIKeyVerificationContributor instead
// of the generic mutation method, without changing other feature contracts.
// Methods must support concurrent calls with independent serial-use handles.
// Risk execution additionally requires its exact typed current-check/finalize
// owner. The exact registration-email, password-reset and magic-link profiles
// and organization invitation/anonymous upgrade profiles require their typed atomic participants. Other capability/OTP
// profiles remain rejected until their typed phases exist.
type FeatureExecutionContributor interface {
	FeatureContributor
	RecoveryContributor
	ValidateFeatureCommand(identity.Command, CommandPlan) error
	ApplyFeature(context.Context, Work, identity.Command) (identity.FeatureReceipt, error)
}

// FeatureCommitContributor optionally rechecks the exact native feature's
// original admission after all required persistence and journal writes, just
// before SQL commit. Existing contributors remain source-compatible. Check
// receives the original immutable command and serial generation-bound Work;
// FeatureScope is available only for this exact synchronous invocation, while
// Apply-only command identity is unavailable. The check may perform bounded
// primary reads and inspect original facts, never mutate, stage effects, renew
// admission, perform network IO, retain Work or begin another transaction.
// Errors or panics deny and roll back provisional effects; SQL commit ambiguity
// retains its existing Unknown outcome. Calls on independent Work may overlap.
type FeatureCommitContributor interface {
	FeatureExecutionContributor
	CheckFeatureCommit(context.Context, Work, identity.Command) error
}

// Keep both pre-transaction and open-Work validation inside the same redaction
// boundary. Validation has no authority to preserve callback diagnostics.
func validateFeatureCommand(phase FeatureExecutionContributor, command identity.Command, plan CommandPlan) (err error) {
	defer func() {
		if recover() != nil {
			err = identity.UnavailableError{}
		}
	}()
	if spec, ok := command.Feature(); plan.SCIMReconcileApply != nil || ok && scimManagedReconcileApplyClaimed(spec.Binding.OperationID, spec.Binding.SchemaID) {
		_, final := phase.(FeatureCommitContributor)
		if !final || !validSCIMManagedReconcileApplyCommand(command, plan) {
			return invalidPlan()
		}
	}
	if spec, ok := command.Feature(); plan.SCIMManagedReconcileWithdrawal != nil || ok && scimManagedReconcileWithdrawalClaimed(spec.Binding.OperationID, spec.Binding.SchemaID) {
		_, final := phase.(FeatureCommitContributor)
		if !final || !validSCIMManagedReconcileWithdrawalCommand(command, plan) {
			return invalidPlan()
		}
	}
	if validateOrganizationInvitationOriginCommand(command, plan) != nil {
		return invalidPlan()
	}
	if err := phase.ValidateFeatureCommand(command, plan); err != nil {
		return err
	}
	if spec, ok := command.Feature(); ok && adminMFARecoveryIssueCaptureClaimed(spec.Binding) {
		_, final := phase.(FeatureCommitContributor)
		_, exact := adminMFARecoveryIssueCaptureObservationSpec(command)
		if !final || !exact || !validAdminMFARecoveryIssueCaptureDeclaration(spec.Binding, plan) {
			return invalidPlan()
		}
	}
	if spec, ok := command.Feature(); ok && adminMFARecoveryIssueClaimed(spec.Binding) {
		if !validAdminMFARecoveryIssueOwner(phase) || !validAdminMFARecoveryIssuePlan(spec.Binding, plan) || !validAdminMFARecoveryIssueCommand(command, plan) {
			return invalidPlan()
		}
	}
	if spec, ok := command.Feature(); ok && spec.Operation.SubjectRequirement == identity.FeatureSubjectRecord {
		_, final := phase.(FeatureCommitContributor)
		if !final || plan.Feature == nil || recordFeatureEvent(*plan.Feature) == "" {
			return invalidPlan()
		}
	}
	if spec, ok := command.Feature(); ok && spec.Operation == CanonicalSessionRevokeOneRegistration().Operation {
		_, final := phase.(FeatureCommitContributor)
		if !final || !canonicalSessionRevokedCommandMatches(command, plan) {
			return invalidPlan()
		}
	}
	if spec, ok := command.Feature(); ok && spec.Operation == CanonicalSessionRevokeFamilyRegistration().Operation {
		_, final := phase.(FeatureCommitContributor)
		if !final || !canonicalSessionFamilyRevokedCommandMatches(command, plan) {
			return invalidPlan()
		}
	}
	if sessionBearerSelected(plan.Feature) {
		spec, ok := command.Feature()
		_, final := phase.(FeatureCommitContributor)
		if !ok || !final || spec.Operation != plan.Feature.Operation || !sessionBearerCommandMatchesSource(spec, plan) {
			return invalidPlan()
		}
		if spec.Operation.OperationID == sessionBearerAuthorizeID {
			if !validSessionBearerAuthorizePlan(spec.Binding, plan) || plan.CapabilityIssuance == nil {
				return invalidPlan()
			}
		} else if !validSessionBearerIssuePlan(spec.Binding, plan) {
			return invalidPlan()
		}
		return nil
	}
	if oauthAccountAccessTokenSelected(plan.Feature) {
		_, final := phase.(FeatureCommitContributor)
		bound, valid := parseOAuthAccountAccessTokenCommand(command)
		if !final || !valid || bound.vaultVersion != plan.OAuthAccountAccessTokenGeneration {
			return invalidPlan()
		}
		return nil
	}
	if f, ok := command.Feature(); ok && scimManagedReconcileClaimed(f.Binding.OperationID, f.Binding.SchemaID) {
		_, final := phase.(FeatureCommitContributor)
		if !final || !validSCIMManagedReconcileDryRunCommand(command, plan) {
			return invalidPlan()
		}
		return nil
	}
	if plan.SCIMReconcileDryRunVersion != 0 {
		return invalidPlan()
	}
	if plan.Feature != nil && plan.Feature.Operation.OperationID == FirstPasswordRegistration().Operation.OperationID {
		native, ok := phase.(FirstPasswordContributor)
		if !ok {
			return invalidFirstPassword()
		}
		_, err := firstPasswordCommand(native, command, plan)
		return err
	}
	if auditExportSelected(plan.Feature) {
		spec, ok := command.Feature()
		_, final := phase.(FeatureCommitContributor)
		_, audits := phase.(AuditContributor)
		if !ok || !final || !audits || !validAuditExportPlan(spec.Binding, plan) {
			return invalidPlan()
		}
	}
	if privacyArchiveHoldSelected(plan.Feature) {
		_, final := phase.(FeatureCommitContributor)
		if !final || plan.Lifecycle == nil || !validPrivacyArchiveHoldCommand(command, *plan.Feature, *plan.Lifecycle) {
			return invalidPlan()
		}
	}
	if plan.Feature != nil && plan.Feature.Operation == oauthSessionTokenOperation() {
		spec, ok := command.Feature()
		_, final := phase.(FeatureCommitContributor)
		if !ok || !final || spec.Operation != oauthSessionTokenOperation() || !validOAuthSessionTokenPlan(spec.Binding, plan) {
			return invalidPlan()
		}
		return nil
	}
	if plan.Feature != nil && plan.Feature.Operation == SessionTransferConsumeRegistration().Operation {
		spec, ok := command.Feature()
		_, final := phase.(FeatureCommitContributor)
		if !ok || !final || spec.Operation != plan.Feature.Operation || !validSessionTransferConsumePlan(spec.Binding, plan) {
			return invalidPlan()
		}
		return nil
	}
	if plan.Feature != nil && sessionProofGeneration(plan.Feature.Operation) {
		spec, ok := command.Feature()
		_, final := phase.(FeatureCommitContributor)
		if !ok || !final || spec.Operation != plan.Feature.Operation || !validSessionProofGenerationPlan(spec.Binding, plan) || plan.CapabilityIssuance == nil {
			return invalidPlan()
		}
	}
	if oauthProxyRetirementSelected(plan) {
		if _, ok := decodeOAuthProxyRetirement(command); !ok {
			return invalidPlan()
		}
	}
	if oneTapOriginRetirementSelected(plan) {
		if _, ok := decodeOneTapOriginRetirement(command); !ok {
			return invalidPlan()
		}
	}
	if plan.Feature != nil && plan.Feature.Operation == SSOSAMLIDPArrivalOperation() && !plainSSOSAMLIDPArrival(command) {
		return invalidPlan()
	}
	if plan.Feature != nil && plan.Feature.Operation == SSOSAMLIDPLogoutOperation() && !plainSSOSAMLIDPLogout(command) {
		return invalidPlan()
	}
	if plan.Feature != nil && plan.Feature.Operation == SSOSAMLLogoutRelayIssueOperation() && !validSSOSAMLLogoutRelayIssueCommand(command, plan) {
		return invalidPlan()
	}
	if breakGlassIssueSelected(plan.Feature) && !validSSOBreakGlassIssueCommand(command, plan) {
		return invalidPlan()
	}
	if breakGlassConsumeSelected(plan.Feature) {
		owner, ok := phase.(SSOBreakGlassConsumptionContributor)
		if !ok || !validSSOBreakGlassConsumeCommand(command, plan) {
			return invalidPlan()
		}
		return owner.ValidateSSOBreakGlassConsumption(command, *plan.Capability)
	}
	if privacyDownloadConsumptionSelected(plan.Feature) {
		spec, ok := command.Feature()
		_, final := phase.(FeatureCommitContributor)
		if !ok || !final || spec.Operation != plan.Feature.Operation || !validPrivacyDownloadConsumptionPlan(spec.Binding, plan) {
			return invalidPlan()
		}
		return nil
	}
	if privacyExportCancellationSelected(plan.Feature) {
		spec, ok := command.Feature()
		_, final := phase.(FeatureCommitContributor)
		if !ok || !final || !validPrivacyExportCancellationPlan(spec.Binding, plan) ||
			!privacyExportCancellationCommand(command, plan.PrivacyExportCancellationVersion) {
			return invalidPlan()
		}
		return nil
	}
	if plan.Feature != nil && plan.Feature.Operation == SSOOIDCExplicitLinkStartOperation() {
		_, admission := phase.(FeatureAdmissionPreparationContributor)
		_, final := phase.(FeatureCommitContributor)
		if !admission || !final || !validSSOOIDCExplicitLinkStartCommand(command, plan) {
			return invalidPlan()
		}
	}
	if plan.Feature != nil && plan.Feature.Operation == OneTapLinkStartOperation() && !validOneTapLinkStartCommand(command, plan) {
		return invalidPlan()
	}
	if plan.Feature != nil && plan.SCIMBulkDenial == 0 && scimUserUpdateSelected(plan.Feature.Operation) {
		update, err := scimUserUpdateCommandPlan(command)
		_, finalCheck := phase.(FeatureCommitContributor)
		if err != nil || !finalCheck || plan.SubjectType != "scim_user" || plan.SCIMUserUpdate == nil || *plan.SCIMUserUpdate != update {
			return invalidSCIMUpdate()
		}
	}
	if anonymousUpgradePreparationSelected(plan) {
		owner, ok := phase.(AnonymousUpgradePreparationContributor)
		if !ok {
			return invalidPlan()
		}
		return owner.ValidateAnonymousUpgradePreparation(command, cloneCapabilityIssuancePlan(plan.CapabilityIssuance))
	}
	if oauthConsentSelected(plan) {
		if plan.Feature.Operation == identity.OAuthAccountSelectionContinuationOperation() {
			spec, ok := command.Feature()
			if !ok || !validOAuthAccountSelectionOwner(spec.Binding, phase) {
				return invalidPlan()
			}
		}
		owner, ok := phase.(OAuthConsentContributor)
		if !ok {
			return invalidPlan()
		}
		return owner.ValidateOAuthConsent(command)
	}
	if plan.Feature != nil && plan.Feature.Operation == CurrentAddressChangeRequestOperation() {
		owner, ok := phase.(CurrentAddressChangeRequestContributor)
		if !ok {
			return invalidPlan()
		}
		return owner.ValidateCurrentAddressChangeRequest(command, plan)
	}
	if plan.Feature != nil && organizationInvitationIssuanceOperation(plan.Feature.Operation) {
		owner, ok := phase.(OrganizationInvitationIssuanceContributor)
		if !ok {
			return invalidPlan()
		}
		return owner.ValidateOrganizationInvitationIssuance(command, plan)
	}
	if plan.Feature != nil && otpEmailMutationOperation(plan.Feature.Operation) {
		p, ok := phase.(ManagedEmailVerificationContributor)
		if !ok {
			return invalidEmailVerification()
		}
		_, _, err := managedEmailVerificationCommand(p, command, plan)
		return err
	}
	if plan.Feature != nil && plan.Feature.Operation == emailRemovalOperation() {
		p, ok := phase.(EmailRemovalContributor)
		if !ok {
			return invalidEmailRemoval()
		}
		_, _, err := emailRemovalCommand(p, command, plan)
		return err
	}
	if plan.Feature != nil && plan.Feature.Operation == phoneRemovalOperation() {
		p, ok := phase.(PhoneRemovalContributor)
		if !ok {
			return invalidPhoneRemoval()
		}
		_, _, err := phoneRemovalCommand(p, command, plan)
		return err
	}
	if plan.Feature != nil && plan.Feature.Operation == phoneChangeOperation() {
		p, ok := phase.(PhoneChangeContributor)
		if !ok {
			return invalidPhoneChange()
		}
		_, _, err := phoneChangeCommand(p, command, plan)
		return err
	}
	if plan.Feature != nil && plan.Feature.Operation == usernameRenameOperation() {
		p, ok := phase.(UsernameRenameContributor)
		if !ok {
			return invalidUsernameRename()
		}
		_, _, err := usernameRenameCommand(p, command, plan)
		return err
	}
	if plan.Feature != nil && emailAttachmentOperation(plan.Feature.Operation) {
		p, ok := phase.(EmailAttachmentContributor)
		if !ok {
			return invalidEmailAttachment()
		}
		_, _, err := emailAttachmentCommand(p, command, plan)
		return err
	}
	if plan.Feature != nil && plan.Feature.Operation == phoneEnrollmentOperation() {
		p, ok := phase.(PhoneEnrollmentContributor)
		if !ok {
			return invalidPhoneEnrollment()
		}
		_, _, err := phoneEnrollmentCommand(p, command, plan)
		return err
	}
	if plan.Feature != nil && plan.Feature.Operation == phoneVerificationOperation() {
		p, ok := phase.(PhoneVerificationContributor)
		if !ok {
			return invalidPhoneVerification()
		}
		_, _, err := phoneVerificationCommand(p, command, plan)
		return err
	}
	if plan.Feature != nil && plan.Feature.Operation == PhoneSignupVerifyRegistration().Operation {
		p, ok := phase.(PhoneSignupCreationContributor)
		if !ok {
			return invalidPhoneSignupCreation()
		}
		_, _, err := phoneSignupCreationCommand(p, command, plan)
		return err
	}
	if plan.MFAContinuation != nil && (phoneOTPMFAOperation(plan) || passwordMFAOperation(plan) || emailVerificationMFAOperation(plan) || passkeyMFAOperation(plan) || oauthMFAOperation(plan)) {
		return validateMFAContinuation(phase, command, plan)
	}
	if requiredPasswordChangeIssuanceSelected(plan) {
		_, err := validateRequiredPasswordChangeIssuance(phase, command, plan)
		return err
	}
	if plan.Capability != nil {
		if plan.Feature != nil && plan.Feature.Operation == identity.RequiredPasswordChangeOperation() {
			p, ok := phase.(RequiredPasswordChangeContributor)
			if !ok {
				return invalidCredentialReplacement()
			}
			_, err := replacementCommand(p, command, plan)
			return err
		}
		if plan.Feature != nil && plan.Feature.Operation == ssoDomainEvidenceOperation() {
			return validateSSODomainEvidenceConsumption(phase, command, plan)
		}
		if plan.Feature != nil && providerSigninConsumptionOperation(plan.Feature.Operation) {
			return validateProviderSigninConsumption(phase, command, plan)
		}
		if plan.Feature != nil && plan.Feature.Operation == SSOSAMLLogoutRelaySettlementOperation() {
			return validateSSOSAMLLogoutRelaySettlement(phase, command, plan)
		}
		if plan.Feature != nil && oauthCallbackDenialSelected(plan.Feature.Operation) {
			if _, ok := phase.(FeatureCommitContributor); !ok {
				return invalidPlan()
			}
			return nil
		}
		if plan.Feature != nil && plan.Feature.Operation == anonymousUpgradeOperation() {
			return validateAnonymousUpgrade(phase, command, plan)
		}
		if plan.Feature != nil && plan.Feature.Operation == organizationInvitationAcceptOperation() {
			return validateOrganizationInvitationConsumption(phase, command, plan)
		}
		if plan.MFACompletion != nil {
			return validateMFACompletion(phase, command, plan)
		}
		if plan.Feature != nil && plan.Feature.Operation == magicLinkConsumeOperation() {
			return validateMagicLinkConsumption(phase, command, plan)
		}
		if plan.Feature != nil && credentialResetSelected(plan.Feature.Operation) {
			p, ok := phase.(CredentialResetContributor)
			if !ok {
				return invalidCredentialReset()
			}
			_, err := credentialResetCommand(p, command, plan)
			return err
		}
		if plan.Feature != nil && managedEmailConfirmationOperation(plan.Feature.Operation) {
			p, ok := phase.(ManagedEmailVerificationContributor)
			if !ok {
				return invalidEmailVerification()
			}
			_, _, err := managedEmailVerificationCommand(p, command, plan)
			return err
		}
		p, ok := phase.(EmailVerificationContributor)
		if !ok {
			return invalidEmailVerification()
		}
		_, err := emailVerificationCommand(p, command, plan)
		return err
	}
	if plan.Feature != nil && credentialCompromiseOperation(plan.Feature.Operation) {
		p, ok := phase.(CredentialCompromiseContributor)
		if !ok {
			return invalidCredentialCompromise()
		}
		_, err := compromiseCommand(p, command, plan)
		return err
	}
	if plan.Feature != nil && credentialReplacementOperation(plan.Feature.Operation) {
		p, ok := phase.(CredentialReplacementContributor)
		if !ok {
			return invalidCredentialReplacement()
		}
		_, err := replacementCommand(p, command, plan)
		return err
	}
	return nil
}

func (r *ContributorRegistry) admitFeaturePlan(b identity.CommandBinding, fingerprint [32]byte, p CommandPlan) (*admittedKernelPlan, error) {
	return r.admitFeaturePlanMode(b, fingerprint, p, false)
}

// Feature operations with a fixed one-use profile. MFA selects one-use by its
// validated plan, rather than by operation alone.
func featureConsumesSingleCapability(op identity.FeatureOperation) bool {
	return op == SessionBearerIssueRegistration().Operation || op == SessionTransferConsumeRegistration().Operation || op == oauthSessionTokenOperation() || oauthCallbackDenialSelected(op) || providerSigninConsumptionOperation(op) ||
		op == SSOSAMLLogoutRelaySettlementOperation() || op == SSOBreakGlassConsumeOperation() || op == registrationEmailVerificationOperation() ||
		managedEmailConfirmationOperation(op) || op == CurrentAddressChangeConfirmationOperation() || credentialResetSelected(op) || op == identity.RequiredPasswordChangeOperation() || op == magicLinkConsumeOperation() ||
		op == organizationInvitationAcceptOperation() || op == anonymousUpgradeOperation() || op == PrivacyExportDownloadOperation() || op == ssoDomainEvidenceOperation()
}

// These features use the existing capability participant directly. Other
// consumers have typed extra effects or additional capability slots.
func usesStandardCapabilityExecution(op identity.FeatureOperation) bool {
	return op == SessionBearerIssueRegistration().Operation || op == SessionTransferConsumeRegistration().Operation || op == oauthSessionTokenOperation() || oauthCallbackDenialSelected(op) || op == PrivacyExportDownloadOperation() || op == ssoDomainEvidenceOperation()
}

func (r *ContributorRegistry) admitFeaturePlanMode(b identity.CommandBinding, fingerprint [32]byte, p CommandPlan, preparation bool) (*admittedKernelPlan, error) {
	if p.Feature != nil && p.Feature.Operation == passkeyRegistrationOperation() {
		if r == nil || r.state == nil || p.PasskeyRegistration == nil {
			return nil, invalidPlan()
		}
	}
	if p.MFAContinuation != nil && (r == nil || r.state == nil) {
		return nil, invalidPlan()
	}
	if p.MagicLinkRegistration != nil && (r == nil || r.state == nil) {
		return nil, invalidPlan()
	}
	if p.Capability != nil && (p.Feature == nil || !featureConsumesSingleCapability(p.Feature.Operation) && !validMFACompletionPlan(b, p)) {
		return nil, invalidPlan()
	}
	digest, err := FeaturePlanDigest(b, fingerprint, p)
	if preparation && ungeneratedMFAContinuation(p.MFAContinuation) {
		wire, e := encodeMFAContinuationPlanMode(b, fingerprint, p, true)
		err = e
		if e == nil {
			digest = sha256.Sum256(wire)
		}
	}
	if err != nil || digest != p.Digest || p.SubjectType == "" {
		return nil, invalidPlan()
	}
	feature, err := r.selectFeatureOperation(*p.Feature)
	if err != nil {
		return nil, invalidPlan()
	}
	if _, ok := feature.contributor.(FeatureExecutionContributor); !ok {
		return nil, invalidPlan()
	}
	if adminMFARecoveryIssueCaptureClaimed(b) {
		// The native approver must still be current after its provisional
		// approval and journal writes, before the protected Work commits.
		if _, final := feature.contributor.(FeatureCommitContributor); !final || !validAdminMFARecoveryIssueCaptureDeclaration(b, p) {
			return nil, invalidPlan()
		}
	}
	if adminMFARecoveryIssueClaimed(b) {
		valid := validAdminMFARecoveryIssuePlan(b, p)
		if preparation {
			valid = validAdminMFARecoveryIssueBase(b, p)
		}
		if !validAdminMFARecoveryIssueOwner(feature.contributor) || !valid {
			return nil, invalidPlan()
		}
	}
	if p.Feature.Operation.SubjectRequirement == identity.FeatureSubjectRecord {
		// Native SSO must recheck the original source and service authority in
		// this Work after all provisional effects have been staged.
		if _, final := feature.contributor.(FeatureCommitContributor); !final {
			return nil, invalidPlan()
		}
	}
	if sessionBearerSelected(p.Feature) {
		if _, final := feature.contributor.(FeatureCommitContributor); !final {
			return nil, invalidPlan()
		}
		if p.Feature.Operation.OperationID == sessionBearerIssueID && !validSessionBearerIssuePlan(b, p) {
			return nil, invalidPlan()
		}
	}
	if p.Feature.Operation == oauthSessionTokenOperation() {
		_, final := feature.contributor.(FeatureCommitContributor)
		if !final || !validOAuthSessionTokenPlan(b, p) {
			return nil, invalidPlan()
		}
	}
	if p.Feature.Operation == SessionTransferConsumeRegistration().Operation {
		_, final := feature.contributor.(FeatureCommitContributor)
		if !final || !validSessionTransferConsumePlan(b, p) {
			return nil, invalidPlan()
		}
	}
	if sessionAccountSetRegistration(p.Feature.Operation) != (FeatureRegistration{}) {
		if _, final := feature.contributor.(FeatureCommitContributor); !final || preparation || !validSessionAccountSetPlan(b, p) {
			return nil, invalidPlan()
		}
	}
	if sessionProofGeneration(p.Feature.Operation) {
		_, final := feature.contributor.(FeatureCommitContributor)
		if !final || !validSessionProofGenerationPlan(b, p) || preparation && p.CapabilityIssuance != nil || !preparation && p.CapabilityIssuance == nil {
			return nil, invalidPlan()
		}
	}
	if p.SignupCaptchaRequired {
		_, gated := feature.contributor.(FeatureAdmissionPreparationContributor)
		if !gated || preparation && p.CaptchaEvidence != nil || !preparation && p.CaptchaEvidence == nil {
			return nil, invalidPlan()
		}
	}
	if resetRequestCaptchaSelected(p) {
		_, gated := feature.contributor.(FeatureAdmissionPreparationContributor)
		_, final := feature.contributor.(FeatureCommitContributor)
		if !gated || !final || !validResetRequestCaptchaPlan(b, p) || preparation != (p.CaptchaEvidence == nil) {
			return nil, invalidPlan()
		}
	}
	if magicLinkRequestCaptchaSelected(p) {
		_, gated := feature.contributor.(FeatureAdmissionPreparationContributor)
		_, final := feature.contributor.(FeatureCommitContributor)
		if !gated || !final || !validMagicLinkRequestCaptchaPlan(b, p) || preparation != (p.CaptchaEvidence == nil) {
			return nil, invalidPlan()
		}
	}
	if oneTapStartSelected(p) {
		_, gated := feature.contributor.(FeatureAdmissionPreparationContributor)
		_, final := feature.contributor.(FeatureCommitContributor)
		if !gated || !final || !validOneTapStartPlan(b, p) || preparation != (p.CapabilityIssuance == nil) {
			return nil, invalidPlan()
		}
	}
	if oauthProxyStartSelected(p) {
		_, gated := feature.contributor.(FeatureAdmissionPreparationContributor)
		_, final := feature.contributor.(FeatureCommitContributor)
		if !gated || !final || !validOAuthProxyStartPlan(b, p) || preparation != (p.CapabilityIssuance == nil) {
			return nil, invalidPlan()
		}
	}
	if oauthProxyRetirementSelected(p) && preparation {
		return nil, invalidPlan()
	}
	if oneTapOriginRetirementSelected(p) && preparation {
		return nil, invalidPlan()
	}
	if p.SCIMBulkDenial != 0 {
		if _, ok := feature.contributor.(SCIMBulkChildFailureContributor); !ok || preparation {
			return nil, invalidPlan()
		}
	}
	if p.Feature.Operation == SSOSAMLIDPArrivalOperation() {
		if _, final := feature.contributor.(FeatureCommitContributor); !final || preparation || !validSSOSAMLIDPArrivalPlan(b, p) {
			return nil, invalidPlan()
		}
	}
	if p.Feature.Operation == SSOSAMLIDPLogoutOperation() {
		if _, final := feature.contributor.(FeatureCommitContributor); !final || preparation || !validSSOSAMLIDPLogoutPlan(b, p) {
			return nil, invalidPlan()
		}
	}
	if p.Feature.Operation == SSOSAMLLogoutRelayIssueOperation() {
		_, final := feature.contributor.(FeatureCommitContributor)
		_, gated := feature.contributor.(FeatureAdmissionPreparationContributor)
		if !final || preparation && !gated || !validSSOSAMLLogoutRelayIssuePlanMode(b, p, preparation) {
			return nil, invalidPlan()
		}
	}
	if breakGlassIssueSelected(p.Feature) {
		if _, final := feature.contributor.(FeatureCommitContributor); !final || preparation || !validSSOBreakGlassIssuePlan(b, p) {
			return nil, invalidPlan()
		}
	}
	if scimManagedReconcileDryRunSelected(p.Feature) {
		if _, final := feature.contributor.(FeatureCommitContributor); !final || !validSCIMManagedReconcileDryRunPlan(b, p) {
			return nil, invalidPlan()
		}
	}
	if scimManagedReconcileWithdrawalSelected(p.Feature) {
		if _, final := feature.contributor.(FeatureCommitContributor); !final || preparation || !validSCIMManagedReconcileWithdrawalPlan(b, p) {
			return nil, invalidPlan()
		}
	}
	if scimManagedReconcileApplySelected(p.Feature) {
		if _, final := feature.contributor.(FeatureCommitContributor); !final || preparation || !validSCIMManagedReconcileApplyPlan(b, p) {
			return nil, invalidPlan()
		}
	}
	if oauthAccountAccessTokenSelected(p.Feature) {
		if _, final := feature.contributor.(FeatureCommitContributor); !final || !validOAuthAccountAccessTokenPlan(b, p) {
			return nil, invalidPlan()
		}
	}
	if privacyDownloadIssuanceSelected(p.Feature) {
		_, gated := feature.contributor.(FeatureInputAdmissionContributor)
		_, prepared := feature.contributor.(FeaturePreparationContributor)
		_, final := feature.contributor.(FeatureCommitContributor)
		if !gated || !prepared || !final || !validPrivacyDownloadIssuanceBase(b, p) ||
			preparation && p.CapabilityIssuance != nil || !preparation && !validPrivacyDownloadIssuancePlan(b, p) {
			return nil, invalidPlan()
		}
	}
	if privacyDownloadConsumptionSelected(p.Feature) {
		if _, final := feature.contributor.(FeatureCommitContributor); !final || preparation || !validPrivacyDownloadConsumptionPlan(b, p) {
			return nil, invalidPlan()
		}
	}
	if privacyExportCancellationSelected(p.Feature) {
		if _, final := feature.contributor.(FeatureCommitContributor); !final || preparation || !validPrivacyExportCancellationPlan(b, p) {
			return nil, invalidPlan()
		}
	}
	if auditExportSelected(p.Feature) {
		_, final := feature.contributor.(FeatureCommitContributor)
		_, audits := feature.contributor.(AuditContributor)
		if !final || !audits || preparation || !validAuditExportPlan(b, p) {
			return nil, invalidPlan()
		}
	}
	if p.APIKeyVerification != nil {
		if _, ok := feature.contributor.(APIKeyVerificationContributor); !ok {
			return nil, invalidPlan()
		}
	}
	if anonymousUpgradePreparationSelected(p) {
		if _, ok := feature.contributor.(AnonymousUpgradePreparationContributor); !ok || !validAnonymousUpgradePreparation(b, p) || !preparation && p.CapabilityIssuance == nil || preparation && p.CapabilityIssuance != nil {
			return nil, invalidPlan()
		}
	}
	if p.Feature.Operation == CurrentAddressChangeRequestOperation() {
		if _, ok := feature.contributor.(CurrentAddressChangeRequestContributor); !ok || !validCurrentAddressChangeRequestPlan(b, p, preparation) {
			return nil, invalidPlan()
		}
	}
	if organizationInvitationIssuanceOperation(p.Feature.Operation) {
		if _, ok := feature.contributor.(OrganizationInvitationIssuanceContributor); !ok {
			return nil, invalidPlan()
		}
		if preparation && !validOrganizationInvitationPreparation(b, p) || !preparation && !validOrganizationInvitationIssuance(b, p) {
			return nil, invalidPlan()
		}
	}
	if p.Feature.Operation == emailRemovalOperation() {
		if _, ok := feature.contributor.(EmailRemovalContributor); !ok {
			return nil, invalidPlan()
		}
	}
	if p.Feature.Operation == phoneRemovalOperation() {
		if _, ok := feature.contributor.(PhoneRemovalContributor); !ok {
			return nil, invalidPlan()
		}
	}
	if p.Feature.Operation == phoneChangeOperation() {
		if _, ok := feature.contributor.(PhoneChangeContributor); !ok {
			return nil, invalidPlan()
		}
	}
	if p.Feature.Operation == usernameRenameOperation() {
		if _, ok := feature.contributor.(UsernameRenameContributor); !ok {
			return nil, invalidPlan()
		}
	}
	if emailAttachmentOperation(p.Feature.Operation) {
		if _, ok := feature.contributor.(EmailAttachmentContributor); !ok {
			return nil, invalidPlan()
		}
		if p.Feature.Operation == CurrentAddressChangeConfirmationOperation() {
			if _, ok := feature.contributor.(CurrentAddressChangeConfirmationContributor); !ok || !validCurrentAddressChangeConfirmationPlan(b, p, preparation) {
				return nil, invalidPlan()
			}
		}
	}
	if p.Feature.Operation == phoneEnrollmentOperation() {
		if _, ok := feature.contributor.(PhoneEnrollmentContributor); !ok {
			return nil, invalidPlan()
		}
	}
	if p.Feature.Operation == phoneVerificationOperation() {
		if _, ok := feature.contributor.(PhoneVerificationContributor); !ok {
			return nil, invalidPlan()
		}
	}
	if otpFeatureInputAdmissionRequired(p) {
		if _, ok := feature.contributor.(FeatureInputAdmissionContributor); !ok {
			return nil, invalidPlan()
		}
		if _, ok := feature.contributor.(FeatureCommitContributor); !ok {
			return nil, invalidPlan()
		}
	}
	if p.MFAContinuation != nil {
		if phoneOTPMFAOperation(p) {
			if _, ok := feature.contributor.(PhoneOTPMFAChallengeContributor); !ok {
				return nil, invalidPlan()
			}
		} else if passkeyMFAOperation(p) {
			if _, ok := feature.contributor.(PasskeyMFAChallengeContributor); !ok {
				return nil, invalidPlan()
			}
		} else if oauthMFAOperation(p) {
			if _, ok := feature.contributor.(OAuthMFAChallengeContributor); !ok {
				return nil, invalidPlan()
			}
		} else if emailVerificationMFAOperation(p) {
			if _, ok := feature.contributor.(EmailVerificationMFAChallengeContributor); !ok {
				return nil, invalidPlan()
			}
		} else if passwordMFAOperation(p) {
			if _, ok := feature.contributor.(PasswordMFAChallengeContributor); !ok {
				return nil, invalidPlan()
			}
		} else {
			if _, ok := feature.contributor.(MagicLinkMFAChallengeContributor); !ok {
				return nil, invalidPlan()
			}
		}
	}
	if p.PasskeyRegistration != nil {
		if _, ok := feature.contributor.(PasskeyRegistrationContributor); !ok {
			return nil, invalidPlan()
		}
		entries, err := r.selectContributors(p.Contributors)
		if err != nil {
			return nil, invalidPlan()
		}
		for _, entry := range entries {
			if entry.descriptor.Owner == "identity/postgres" {
				if _, ok := entry.contributor.(*Repository); !ok {
					return nil, invalidPlan()
				}
			}
			if entry.descriptor.Owner == "outbox/postgres" {
				if _, ok := entry.contributor.(PasskeyRegistrationLifecycleContributor); !ok {
					return nil, invalidPlan()
				}
			}
		}
	}
	if p.MagicLinkRegistration != nil {
		if _, ok := feature.contributor.(MagicLinkRegistrationContributor); !ok {
			return nil, invalidPlan()
		}
		entries, err := r.selectContributors(p.Contributors)
		if err != nil {
			return nil, invalidPlan()
		}
		for _, entry := range entries {
			if entry.descriptor.Owner == "identity/postgres" {
				if _, ok := entry.contributor.(*Repository); !ok {
					return nil, invalidPlan()
				}
			}
			if entry.descriptor.Owner == "outbox/postgres" {
				if _, ok := entry.contributor.(MagicLinkRegistrationLifecycleContributor); !ok {
					return nil, invalidPlan()
				}
			}
		}
	}
	if p.Capability != nil {
		if providerSigninConsumptionOperation(p.Feature.Operation) {
			switch p.Feature.Operation {
			case identity.OAuthReauthenticationOperation():
				if _, ok := feature.contributor.(OAuthReauthenticationContributor); !ok {
					return nil, invalidPlan()
				}
			case OAuthProxyForwardOperation():
				if _, ok := feature.contributor.(OAuthProxyForwardContributor); !ok {
					return nil, invalidPlan()
				}
			case OneTapCallbackOperation():
				if _, ok := feature.contributor.(OneTapCallbackContributor); !ok {
					return nil, invalidPlan()
				}
			case SSOOIDCExplicitLinkCallbackOperation():
				if _, ok := feature.contributor.(SSOOIDCExplicitLinkContributor); !ok {
					return nil, invalidPlan()
				}
			case OneTapLinkCallbackOperation():
				if _, ok := feature.contributor.(OneTapExplicitLinkContributor); !ok {
					return nil, invalidPlan()
				}
			case ssoOIDCSigninOperation():
				if _, ok := feature.contributor.(SSOOIDCSigninContributor); !ok {
					return nil, invalidPlan()
				}
			case SSOOAuth2SigninOperation():
				if _, ok := feature.contributor.(SSOOAuth2SigninContributor); !ok {
					return nil, invalidPlan()
				}
			case SSOSAMLSigninOperation():
				if _, ok := feature.contributor.(SSOSAMLSigninContributor); !ok {
					return nil, invalidPlan()
				}
			case SSOSAMLIDPConfirmationOperation():
				if _, ok := feature.contributor.(SSOSAMLIDPConfirmationContributor); !ok {
					return nil, invalidPlan()
				}
			default:
				if _, ok := feature.contributor.(OAuthSigninContributor); !ok {
					return nil, invalidPlan()
				}
			}
			if p.CommandCounters == nil {
				if _, ok := feature.contributor.(FeatureAdmissionPreparationContributor); !ok {
					return nil, invalidPlan()
				}
			}
		} else if p.Feature.Operation == SSOSAMLLogoutRelaySettlementOperation() {
			if _, ok := feature.contributor.(SSOSAMLLogoutRelaySettlementContributor); !ok || preparation {
				return nil, invalidPlan()
			}
		} else if breakGlassConsumeSelected(p.Feature) {
			if _, ok := feature.contributor.(SSOBreakGlassConsumptionContributor); !ok || preparation {
				return nil, invalidPlan()
			}
		} else if p.Feature.Operation == ssoDomainEvidenceOperation() {
			if _, ok := feature.contributor.(SSODomainEvidenceConsumptionContributor); !ok || preparation {
				return nil, invalidPlan()
			}
		} else if p.Feature.Operation == identity.RequiredPasswordChangeOperation() {
			if _, ok := feature.contributor.(RequiredPasswordChangeContributor); !ok {
				return nil, invalidPlan()
			}
			if preparation {
				if _, ok := feature.contributor.(RequiredPasswordChangePreparationContributor); !ok {
					return nil, invalidPlan()
				}
			}
		} else if usesStandardCapabilityExecution(p.Feature.Operation) {
			if _, ok := feature.contributor.(FeatureCommitContributor); !ok {
				return nil, invalidPlan()
			}
		} else if p.Feature.Operation == anonymousUpgradeOperation() {
			if _, ok := feature.contributor.(AnonymousUpgradeContributor); !ok {
				return nil, invalidPlan()
			}
		} else if p.Feature.Operation == organizationInvitationAcceptOperation() {
			if _, ok := feature.contributor.(OrganizationInvitationConsumptionContributor); !ok {
				return nil, invalidPlan()
			}
		} else if p.MFACompletion != nil {
			if _, ok := feature.contributor.(MFACompletionContributor); !ok {
				return nil, invalidPlan()
			}
			if p.CommandCounters == nil {
				if _, ok := feature.contributor.(FeatureAdmissionPreparationContributor); !ok {
					return nil, invalidPlan()
				}
			}
		} else if p.Feature.Operation == magicLinkConsumeOperation() {
			if _, ok := feature.contributor.(MagicLinkConsumptionContributor); !ok {
				return nil, invalidPlan()
			}
			// Authentication counters are charged before credential work, not
			// through the protected credential-mutation counter participant.
			// Require the existing retained-admission preparation owner instead;
			// historical counter-backed plans remain independently supported.
			if p.CommandCounters == nil {
				if _, ok := feature.contributor.(FeatureAdmissionPreparationContributor); !ok {
					return nil, invalidPlan()
				}
			}
		} else if credentialResetSelected(p.Feature.Operation) {
			if _, ok := feature.contributor.(CredentialResetContributor); !ok {
				return nil, invalidPlan()
			}
			// The canonical reset policy charges Authentication counters before
			// credential work. Only the existing admission-gated preparation owner
			// can carry those original facts into execution without a session.
			if p.CommandCounters == nil {
				if _, ok := feature.contributor.(FeatureAdmissionPreparationContributor); !ok {
					return nil, invalidPlan()
				}
			}
		} else if p.Feature.Operation == CurrentAddressChangeConfirmationOperation() {
			if _, ok := feature.contributor.(CurrentAddressChangeConfirmationContributor); !ok {
				return nil, invalidPlan()
			}
		} else if managedEmailConfirmationOperation(p.Feature.Operation) {
			if _, ok := feature.contributor.(ManagedEmailVerificationContributor); !ok {
				return nil, invalidPlan()
			}
		} else if _, ok := feature.contributor.(EmailVerificationContributor); !ok {
			return nil, invalidPlan()
		}
	}
	actorKind := audit.ActorService
	if b.ActorKind == authorization.SubjectUser {
		actorKind = audit.ActorHuman
	}
	if !auditSafeID(featureAuditTargetID(b, p.Feature.Operation)) {
		return nil, invalidPlan()
	}
	for _, a := range p.Audits {
		kind, target, err := featureAuditRecordScope(b, p.Feature.Operation, p.SubjectType, a.EventType)
		if err != nil || !auditSafeID(target) {
			return nil, invalidPlan()
		}
		if a.EventType == scimBulkAdmitAudit || a.EventType == scimBulkApplyChildAudit {
			if !scimBulkChildContributorMatches(*p.Feature) || a.RetentionClass != "protected" || len(p.Audits) != 1 {
				return nil, invalidPlan()
			}
			if a.EventType == scimBulkApplyChildAudit && p.Feature.Operation == scimManagedBulkDeleteOperation() && p.SCIMBulkDenial == 0 {
				if _, ok := feature.contributor.(FeatureCommitContributor); !ok {
					return nil, invalidPlan()
				}
			}
			if a.EventType == scimBulkAdmitAudit && (p.Lifecycle.EventType != "identity.scim.bulk_admitted.v1" || p.Lifecycle.BeforeVersion != 0 || p.Lifecycle.AfterVersion != 1) {
				return nil, invalidPlan()
			}
		}
		expected := securityAuditScopeDigest(b, &p.Feature.Operation, kind, target, actorKind, "identity-feature-audit-binding-v1")
		if auditExportSelected(p.Feature) {
			expected = auditExportAuditDigest(b)
		}
		if a.BindingDigest != expected {
			return nil, invalidPlan()
		}
	}
	entries, err := r.selectContributors(p.Contributors)
	if err != nil {
		return nil, invalidPlan()
	}
	if *p.Feature == PhoneSignupVerifyRegistration() {
		var signupOutbox bool
		for _, entry := range entries {
			if entry.descriptor.Owner == "outbox/postgres" {
				_, signupOutbox = entry.contributor.(PhoneSignupCreationLifecycleContributor)
				break
			}
		}
		if !signupOutbox {
			return nil, invalidPlan()
		}
	}
	if oauthConsentSelected(p) {
		if p.Feature.Operation == identity.OAuthAccountSelectionContinuationOperation() && !validOAuthAccountSelectionOwner(b, feature.contributor.(FeatureExecutionContributor)) {
			return nil, invalidPlan()
		}
		if !validOAuthConsentProfile(b, p) {
			return nil, invalidPlan()
		}
		if _, ok := feature.contributor.(OAuthConsentContributor); !ok {
			return nil, invalidPlan()
		}
		for _, entry := range entries {
			if entry.descriptor.Owner == "outbox/postgres" {
				if _, ok := entry.contributor.(OAuthConsentLifecycleContributor); !ok {
					return nil, invalidPlan()
				}
			}
		}
	}
	if validateDeliveryContributor(b, p.Delivery, entries) != nil {
		return nil, invalidPlan()
	}
	if validateIssuanceContributor(b, p.CapabilityIssuance, entries) != nil {
		return nil, invalidPlan()
	}
	if p.Feature.Operation == organizationInvitationAcceptOperation() {
		for _, entry := range entries {
			if entry.descriptor.Owner == "outbox/postgres" {
				if _, ok := entry.contributor.(OrganizationInvitationLifecycleContributor); !ok {
					return nil, invalidPlan()
				}
			}
		}
	}
	if credentialCompromiseOperation(p.Feature.Operation) {
		if _, ok := feature.contributor.(CredentialCompromiseContributor); !ok {
			return nil, invalidPlan()
		}
		if passwordCompromiseCascadeSelected(p.Feature.Operation) {
			if err := validatePasswordCompromiseConsumers(r, p.Feature.Contributor, entries); err != nil {
				return nil, err
			}
		}
		for _, entry := range entries {
			if entry.descriptor.Owner == "identity/postgres" {
				if _, ok := entry.contributor.(*Repository); !ok {
					return nil, invalidPlan()
				}
			}
			if entry.descriptor.Owner == "outbox/postgres" {
				if _, ok := entry.contributor.(CredentialCompromiseLifecycleContributor); !ok {
					return nil, invalidPlan()
				}
			}
		}
	}
	if credentialReplacementOperation(p.Feature.Operation) {
		if _, ok := feature.contributor.(CredentialReplacementContributor); !ok {
			return nil, invalidPlan()
		}
		for _, entry := range entries {
			if entry.descriptor.Owner == "identity/postgres" {
				if _, ok := entry.contributor.(*Repository); !ok {
					return nil, invalidPlan()
				}
			}
			if entry.descriptor.Owner == "outbox/postgres" {
				if _, ok := entry.contributor.(CredentialReplacementLifecycleContributor); !ok {
					return nil, invalidPlan()
				}
			}
		}
	}
	if credentialResetSelected(p.Feature.Operation) {
		for _, entry := range entries {
			if entry.descriptor.Owner == "identity/postgres" {
				if _, ok := entry.contributor.(*Repository); !ok {
					return nil, invalidPlan()
				}
			}
			if entry.descriptor.Owner == "outbox/postgres" {
				if _, ok := entry.contributor.(CredentialResetLifecycleContributor); !ok {
					return nil, invalidPlan()
				}
			}
		}
	}
	for _, entry := range entries {
		if _, ok := entry.contributor.(RecoveryContributor); !ok {
			return nil, invalidPlan()
		}
		switch entry.descriptor.Owner {
		case "identity/postgres":
			if p.Capability != nil {
				if _, ok := entry.contributor.(*Repository); !ok {
					return nil, invalidPlan()
				}
			}
		case "capability/postgres":
			if p.Capability != nil && entry.descriptor.ContractID == "capability.one-use" {
				if _, ok := entry.contributor.(CapabilityExecutionContributor); !ok {
					return nil, invalidPlan()
				}
				if _, ok := capabilityReservationParticipant(entry.contributor); !ok {
					return nil, invalidPlan()
				}
			}
		case "identity/otp/postgres":
			if p.OTP != nil {
				if _, ok := otpAttemptParticipant(entry.contributor); !ok {
					return nil, invalidPlan()
				}
			}
		case "audit/postgres":
			if _, ok := entry.contributor.(AuditContributor); !ok {
				return nil, invalidPlan()
			}
		case "outbox/postgres":
			if _, ok := entry.contributor.(LifecycleContributor); !ok {
				return nil, invalidPlan()
			}
			if !canonicalContributorSupports(entry.contributor, p) {
				return nil, invalidPlan()
			}
		case "identity/risk/postgres":
			if p.CaptchaEvidence != nil {
				if _, ok := captchaUseReservationParticipant(entry.contributor); !ok {
					return nil, invalidPlan()
				}
			}
			if p.CaptchaReplayReservation {
				if _, ok := captchaReplayParticipant(entry.contributor); !ok {
					return nil, invalidPlan()
				}
			}
			// The same store also owns ordinary evidence issuance as the native
			// feature participant. Only a declared consuming role needs reservation.
			if p.RiskEvidence != nil {
				if _, ok := riskReservationParticipant(entry.contributor); !ok {
					return nil, invalidPlan()
				}
			}
			if p.CommandCounters != nil {
				if _, ok := commandCounterParticipant(entry.contributor); !ok {
					return nil, invalidPlan()
				}
			}
		}
	}
	f := *p.Feature
	var lifecycle *LifecyclePlan
	if p.Lifecycle != nil {
		copy := *p.Lifecycle
		lifecycle = &copy
	}
	var risk *RiskEvidencePlan
	if p.RiskEvidence != nil {
		copy := *p.RiskEvidence
		risk = &copy
	}
	var counters *CommandCounterPlan
	if p.CommandCounters != nil {
		copy := *p.CommandCounters
		counters = &copy
	}
	var proof *CapabilityPlan
	if p.Capability != nil {
		copy := *p.Capability
		proof = &copy
	}
	return &admittedKernelPlan{privacyDownloadGeneration: p.PrivacyExportDownloadGeneration, privacyExportCancellationVersion: p.PrivacyExportCancellationVersion,
		phoneSignupRequestAcceptance:      p.PhoneSignupRequestAcceptance,
		scimReconcileDryRunVersion:        p.SCIMReconcileDryRunVersion,
		scimManagedReconcileWithdrawal:    cloneSCIMManagedReconcileWithdrawal(p.SCIMManagedReconcileWithdrawal),
		scimReconcileApply:                cloneSCIMManagedReconcileApply(p.SCIMReconcileApply),
		oauthAccountAccessTokenGeneration: p.OAuthAccountAccessTokenGeneration,
		sessionBearerSourceVersion:        p.SessionBearerSourceVersion,
		captchaConfigurationSuccessor:     p.CaptchaConfigurationSuccessor,
		ssoBreakGlassPolicyVersion:        p.SSOBreakGlassPolicyVersion, ssoBreakGlassConsumption: cloneSSOBreakGlassConsumption(p.SSOBreakGlassConsumption), scimBulkDenial: p.SCIMBulkDenial, scimUserUpdate: cloneSCIMUserUpdatePlan(p.SCIMUserUpdate), apiKeyVerification: cloneAPIKeyVerificationPlan(p.APIKeyVerification), invitationOrigin: cloneOrganizationInvitationOrigin(p.OrganizationInvitationOrigin), mfaCompletion: cloneMFACompletionPlan(p.MFACompletion), mfaContinuation: cloneMFAContinuationPlan(p.MFAContinuation), magicLinkRequestAcceptance: p.MagicLinkRequestAcceptance, magicLinkRegistration: cloneMagicLinkRegistrationPlan(p.MagicLinkRegistration), passkeyRegistration: clonePasskeyRegistrationPlan(p.PasskeyRegistration), registry: r.state, binding: b, digest: digest, contributors: entries, audits: append([]AuditPlan(nil), p.Audits...), lifecycle: lifecycle, capability: proof, risk: risk, counters: counters, captchaReplay: p.CaptchaReplayReservation, captchaUse: cloneCaptchaEvidencePlan(p.CaptchaEvidence), otp: cloneOTPPlan(p.OTP), fingerprint: fingerprint, feature: &f, subjectType: p.SubjectType, delivery: cloneDeliveryPlan(p.Delivery), issuance: cloneCapabilityIssuancePlan(p.CapabilityIssuance), signupAcceptance: p.SignupAcceptance, signupCaptchaRequired: p.SignupCaptchaRequired}, nil
}

// ApplyFeature invokes only the frozen exact native adapter once through Work.
// Input must equal the admitted command's complete keyed intent. It prebuilds
// bounded failure evidence from primary time before mutation, validates the
// native provisional receipt, and stages every declared security/lifecycle slot.
// This is a trusted adapter composition seam, not an authentication endpoint.
// No bearer is generated/revealed. A returned receipt is provisional until
// Commit succeeds; the caller must always defer Abort. Errors poison Work;
// contributor diagnostics/panics are redacted. No local retry is performed.
func (c *Coordinator) ApplyFeature(ctx context.Context, w Work, command identity.Command) (result identity.CommandResult, err error) {
	if ctx == nil || !c.owns(w) || w.state.feature == nil {
		return result, invalidWork()
	}
	if err = w.usable(); err != nil {
		return result, err
	}
	if w.state.featureAttempted || w.state.creation != nil || w.state.profile != nil || w.state.update != nil {
		return result, w.fail(ctx, identity.ConflictError{})
	}
	q, e := prepareClaim(command, c.keys.retained[c.keys.current])
	if e == nil && w.state.execution.reservation.authentication != nil {
		q, e = bindAuthenticationClaim(q, w.state.execution.reservation.authentication, c.keys.retained[c.keys.current])
	}
	expected := w.state.execution.reservation.request
	if w.state.execution.reservation.executionRequest != nil {
		expected = *w.state.execution.reservation.executionRequest
	}
	if e != nil || !bytes.Equal(q.canonical, expected.canonical) {
		return result, w.fail(ctx, identity.ConflictError{})
	}
	p := w.state.execution.reservation.plan
	entry, e := c.registry.selectFeatureOperation(*p.feature)
	if e != nil {
		return result, w.fail(ctx, invalidPlan())
	}
	phase, ok := entry.contributor.(FeatureExecutionContributor)
	if !ok {
		return result, w.fail(ctx, invalidPlan())
	}
	if e = validateFeatureCommand(phase, command, p.snapshot()); e != nil {
		return result, w.fail(ctx, invalidPlan())
	}
	// Declared audit attributes are copied from the command before any
	// domain effect: a missing required field or a value outside its syntax
	// refuses the command as invalid input.
	declaredAudit, e := declaredFeatureAuditValues(p.registry, p.feature, command)
	if e != nil {
		return result, w.fail(ctx, identity.InvalidInputError{Field: "feature_audit_attribute"})
	}
	w.state.featureAttempted = true
	defer func() {
		if recover() != nil {
			result = identity.CommandResult{}
			err = w.fail(ctx, identity.UnavailableError{})
		}
	}()
	now, e := w.DatabaseTime(ctx)
	if e != nil {
		return result, e
	}
	classes := []string{"denied", "conflict", "cancelled", "deadline-exceeded", "dependency-failure"}
	if oauthReauthenticationOperation(p.feature.Operation) {
		classes = append(classes, "reauthentication-required")
	}
	w.state.execution.composedAbortAudits = make(map[string][]audit.Record, len(classes))
	for _, class := range classes {
		records, e := featureMutationAudits(ctx, p, now, class)
		if e != nil {
			return result, w.fail(ctx, e)
		}
		w.state.execution.composedAbortAudits[class] = records
	}
	if e = lockManagedEmailFamily(ctx, w, command); e != nil {
		return result, e
	}
	if initialPasswordOperation(p.feature.Operation) {
		if e = prepareFirstPassword(ctx, w, command, phase); e != nil {
			return result, e
		}
	}
	if e = c.checkCommandCounters(ctx, w, command); e != nil {
		return result, e
	}
	if p.counters != nil {
		// Command is opaque immutable owned input, retained only by this Work
		// for the final current check; it never enters a durable plan or receipt.
		w.state.counterCommand = &command
	}
	if e = c.runRiskExecution(ctx, w, command, false); e != nil {
		return result, e
	}
	if p.risk != nil {
		w.state.riskCommand = &command
	}
	if otpEmailMutationOperation(p.feature.Operation) {
		if e = c.admitOTPFeatureInput(ctx, w, command, p); e != nil {
			return result, e
		}
	}
	if e = c.runCaptchaExecution(ctx, w, command, captchaCheck); e != nil {
		return result, e
	}
	if p.captchaUse != nil {
		w.state.captchaCommand = &command
	}
	if e = c.runOTPExecution(ctx, w, command, otpCheck); e != nil {
		return result, e
	}
	if p.otp != nil {
		w.state.otpCommand = &command
	}
	if e = c.checkAuthenticatedCommand(ctx, w, false); e != nil {
		return result, e
	}
	if credentialCompromiseOperation(p.feature.Operation) {
		if e := prepareCredentialCompromise(ctx, w, command); e != nil {
			return result, e
		}
	}
	if p.feature.Operation == usernameRenameOperation() {
		if e := prepareUsernameRename(ctx, w, command); e != nil {
			return result, e
		}
	}
	if emailAttachmentOperation(p.feature.Operation) {
		if e := prepareEmailAttachment(ctx, w, command); e != nil {
			return result, e
		}
	}
	if p.feature.Operation == phoneEnrollmentOperation() {
		if e := preparePhoneEnrollment(ctx, w, command); e != nil {
			return result, e
		}
	}
	if p.feature.Operation == phoneVerificationOperation() {
		if e := preparePhoneVerification(ctx, w, command); e != nil {
			return result, e
		}
	}
	if p.feature.Operation == emailRemovalOperation() {
		if e := prepareEmailRemoval(ctx, w, command); e != nil {
			return result, e
		}
	}
	if p.feature.Operation == phoneRemovalOperation() {
		if e := preparePhoneRemoval(ctx, w, command); e != nil {
			return result, e
		}
	}
	if p.feature.Operation == phoneChangeOperation() {
		if e := preparePhoneChange(ctx, w, command); e != nil {
			return result, e
		}
	}
	if otpEmailMutationOperation(p.feature.Operation) {
		if e := prepareManagedEmailVerification(ctx, w, command); e != nil {
			return result, e
		}
	}
	if credentialReplacementOperation(p.feature.Operation) {
		if e := prepareCredentialReplacement(ctx, w, command); e != nil {
			return result, e
		}
	}
	if p.feature.Operation == SessionTransferConsumeRegistration().Operation || p.feature.Operation == SessionBearerIssueRegistration().Operation {
		if e := c.checkPreparedAdmission(w); e != nil {
			return result, w.fail(ctx, e)
		}
	}
	if p.capability != nil {
		if providerSigninConsumptionOperation(p.feature.Operation) {
			if e := prepareProviderSigninConsumption(ctx, w); e != nil {
				return result, e
			}
		} else if p.feature.Operation == SSOSAMLLogoutRelaySettlementOperation() {
			if e := c.applySSOSAMLLogoutRelaySettlement(ctx, w); e != nil {
				return result, e
			}
		} else if breakGlassConsumeSelected(p.feature) {
			if e := c.applySSOBreakGlassConsumption(ctx, w); e != nil {
				return result, e
			}
		} else if usesStandardCapabilityExecution(p.feature.Operation) {
			if e := c.runCapabilityExecution(ctx, w, false); e != nil {
				return result, e
			}
		} else if p.feature.Operation == anonymousUpgradeOperation() {
			if e := prepareAnonymousUpgradeConsumption(ctx, w); e != nil {
				return result, e
			}
		} else if p.feature.Operation == organizationInvitationAcceptOperation() {
			if e := prepareOrganizationInvitationConsumption(ctx, w); e != nil {
				return result, e
			}
		} else if p.mfaCompletion != nil {
			if e := prepareMFACompletionConsumption(ctx, w); e != nil {
				return result, e
			}
		} else if p.feature.Operation == magicLinkConsumeOperation() {
			if e := prepareMagicLinkConsumption(ctx, w); e != nil {
				return result, e
			}
		} else if credentialResetSelected(p.feature.Operation) {
			if e := prepareCredentialReset(ctx, w, command); e != nil {
				return result, e
			}
		} else if p.feature.Operation == identity.RequiredPasswordChangeOperation() {
			// The exact replacement preparation above already locked the pending
			// generation. Its one-use owner finalizes with the successor below.
			if w.state.requiredPasswordChangeIntent == nil {
				return result, w.fail(ctx, invalidCredentialReplacement())
			}
		} else if p.feature.Operation == CurrentAddressChangeConfirmationOperation() {
			if e := c.applyCurrentAddressChangeConfirmationProof(ctx, w); e != nil {
				return result, e
			}
		} else if managedEmailConfirmationOperation(p.feature.Operation) {
			if e := prepareManagedEmailVerification(ctx, w, command); e != nil {
				return result, e
			}
		} else if e := prepareEmailVerification(ctx, w, command); e != nil {
			return result, e
		}
	}
	if e := c.checkPreparedAdmission(w); e != nil {
		return result, w.fail(ctx, e)
	}
	receipt, e := invokeFeature(phase, ctx, w, command)
	if e != nil {
		_, _, _, safe := abortClassification(e)
		return result, w.fail(ctx, safe)
	}
	if e = w.usable(); e != nil {
		return result, e
	}
	if passwordCompromiseCascadeSelected(p.feature.Operation) {
		if e = applyPasswordCompromiseConsumers(ctx, w, p.contributors); e != nil {
			return result, e
		}
	}
	if p.scimBulkDenial != 0 {
		// This profile can only reach a terminal result through the typed
		// failure callback. A successful native receipt is never admissible.
		return result, w.fail(ctx, invalidPlan())
	}
	if privacyArchiveHoldSelected(p.feature) && !w.state.privacyArchiveHoldApplied {
		return result, w.fail(ctx, invalidWork())
	}
	var before, after uint64
	if sessionBearerSelected(p.feature) {
		if p.sessionBearerSourceVersion == 0 {
			return result, w.fail(ctx, invalidPlan())
		}
		before, after = p.sessionBearerSourceVersion, p.sessionBearerSourceVersion
	} else if scimManagedReconcileDryRunSelected(p.feature) {
		if w.state.scimReconcileDryRunResultDigest == ([32]byte{}) || p.scimReconcileDryRunVersion == 0 {
			return result, w.fail(ctx, invalidWork())
		}
		before, after = p.scimReconcileDryRunVersion, p.scimReconcileDryRunVersion
	} else if scimManagedReconcileWithdrawalSelected(p.feature) {
		if !validSCIMManagedReconcileWithdrawalPlan(p.binding, p.snapshot()) {
			return result, w.fail(ctx, invalidPlan())
		}
		before = p.scimManagedReconcileWithdrawal.ContributionVersion
		after = before + 1
	} else if scimManagedReconcileApplySelected(p.feature) {
		progress := w.state.scimReconcileApplyPreparation
		if !validSCIMManagedReconcileApplyPlan(p.binding, p.snapshot()) || progress == nil || progress.digest != p.scimReconcileApply.CandidateDigest {
			return result, w.fail(ctx, invalidWork())
		}
		before, after = p.scimReconcileApply.ConnectionVersion, p.scimReconcileApply.ConnectionVersion
	} else if oauthAccountAccessTokenSelected(p.feature) {
		if !w.state.oauthAccessTokenApplyChecked || p.oauthAccountAccessTokenGeneration == 0 {
			return result, w.fail(ctx, invalidWork())
		}
		before, after = p.oauthAccountAccessTokenGeneration, p.oauthAccountAccessTokenGeneration
	} else if privacyDownloadAuditOnlySelected(p.feature) {
		if !w.state.privacyDownloadArtifact.manifest.Valid() || w.state.privacyDownloadArtifact.generation != p.privacyDownloadGeneration {
			return result, w.fail(ctx, invalidWork())
		}
		before, after = p.privacyDownloadGeneration, p.privacyDownloadGeneration
	} else if privacyExportCancellationSelected(p.feature) {
		if !w.state.privacyExportCancellationApplied || p.privacyExportCancellationVersion == 0 {
			return result, w.fail(ctx, invalidWork())
		}
		before, after = p.privacyExportCancellationVersion, p.privacyExportCancellationVersion
	} else if auditExportSelected(p.feature) {
		if w.state.auditExportEvidence == nil {
			return result, w.fail(ctx, invalidWork())
		}
		before, after = auditInvestigationVersion, auditInvestigationVersion
	} else if breakGlassIssueSelected(p.feature) {
		intent, ok := decodeSSOBreakGlassIssue(command)
		if !ok || intent.PolicyVersion != p.ssoBreakGlassPolicyVersion {
			return result, w.fail(ctx, invalidPlan())
		}
		before, after = intent.PolicyVersion, intent.PolicyVersion
	} else if breakGlassConsumeSelected(p.feature) {
		if w.state.ssoBreakGlassRecovery == nil || w.state.ssoBreakGlassRecovery.effect == nil {
			return result, w.fail(ctx, invalidWork())
		}
		before, after = p.ssoBreakGlassPolicyVersion, p.ssoBreakGlassPolicyVersion
	} else {
		if p.lifecycle == nil {
			return result, w.fail(ctx, invalidPlan())
		}
		before, after = p.lifecycle.BeforeVersion, p.lifecycle.AfterVersion
	}
	if w.state.rows != nil || receipt.Operation != p.feature.Operation || receipt.BeforeVersion != before || receipt.AfterVersion != after {
		return result, w.fail(ctx, identity.InvalidInputError{Field: "feature_receipt"})
	}
	if canonicalCaptchaSiteRegistration(*p.feature) || *p.feature == HIBPCacheResetRegistration() || *p.feature == HIBPConfigurationChangeRegistration() || *p.feature == CanonicalSessionRevokeOneRegistration() || *p.feature == CanonicalSessionRevokeFamilyRegistration() || *p.feature == RiskPolicyChangeRegistration() {
		// Canonical staging projects this actual, validated native CAS
		// receipt, not a declaration of a mutation that has not occurred.
		stored, original := receipt, command
		w.state.featureReceipt, w.state.featureCommitCommand = &stored, &original
	}
	if initialPasswordOperation(p.feature.Operation) && (w.state.firstPassword == nil || !w.state.firstPassword.created) {
		return result, w.fail(ctx, invalidFirstPassword())
	}
	if p.passkeyRegistration != nil && w.state.registrationUser == nil {
		return result, w.fail(ctx, invalidPasskeyRegistration())
	}
	if *p.feature == PhoneSignupVerifyRegistration() && w.state.registrationUser == nil {
		return result, w.fail(ctx, invalidPhoneSignupCreation())
	}
	if p.feature.Operation == scimUserCreationOperation() && w.state.scimUserCreation == nil {
		return result, w.fail(ctx, invalidSCIMCreation())
	}
	if p.feature.Operation == SSOOIDCExplicitLinkCallbackOperation() && w.state.ssoOIDCExplicitLink == nil {
		return result, w.fail(ctx, invalidSSOOIDCExplicitLink())
	}
	if scimUserUpdateSelected(p.feature.Operation) && (p.scimUserUpdate == nil || p.scimUserUpdate.Required != (w.state.scimUserUpdate != nil)) {
		return result, w.fail(ctx, invalidSCIMUpdate())
	}
	if oauthConsentSelected(p.snapshot()) && w.state.oauthConsent == nil || p.feature.Operation == organizationInvitationAcceptOperation() && w.state.invitationMembership == nil {
		return result, w.fail(ctx, identity.InvalidInputError{Field: "feature_receipt"})
	}
	if w.state.credentialIntent != nil {
		if e := applyCredentialCompromise(ctx, w); e != nil {
			return result, e
		}
	}
	if w.state.replacementIntent != nil {
		if e := applyCredentialReplacement(ctx, w); e != nil {
			return result, e
		}
	}
	if w.state.emailVerification != nil {
		if e := applyEmailVerification(ctx, w); e != nil {
			return result, e
		}
	}
	if w.state.usernameRename != nil {
		if e := applyUsernameRename(ctx, w); e != nil {
			return result, e
		}
	}
	if w.state.emailAttachment != nil {
		if e := applyEmailAttachment(ctx, w); e != nil {
			return result, e
		}
	}
	if w.state.phoneEnrollment != nil {
		if e := applyPhoneEnrollment(ctx, w); e != nil {
			return result, e
		}
	}
	if w.state.phoneVerification != nil {
		if e := applyPhoneVerification(ctx, w); e != nil {
			return result, e
		}
	}
	if w.state.emailRemoval != nil {
		if e := applyEmailRemoval(ctx, w); e != nil {
			return result, e
		}
	}
	if w.state.phoneRemoval != nil {
		if e := applyPhoneRemoval(ctx, w); e != nil {
			return result, e
		}
	}
	if w.state.phoneChange != nil {
		if e := applyPhoneChange(ctx, w); e != nil {
			return result, e
		}
	}
	if w.state.managedEmailVerification != nil {
		if e := applyManagedEmailVerification(ctx, w); e != nil {
			return result, e
		}
	}
	var success []audit.Record
	if p.apiKeyVerification != nil {
		success, e = stageAPIKeyVerificationEffects(ctx, w, now)
		if e != nil {
			return result, w.fail(ctx, e)
		}
	} else {
		if auditExportSelected(p.feature) {
			var record audit.Record
			record, e = buildAuditExportAudit(ctx, p.binding, now, audit.OutcomeSucceeded, *w.state.auditExportEvidence)
			if e == nil {
				success = []audit.Record{record}
			}
		} else {
			var selected bool
			success, selected, e = adminPasswordSetSuccessAudit(ctx, p, command, now)
			if !selected {
				if passwordCompromiseCascadeSelected(p.feature.Operation) {
					original := command
					w.state.auditReasonCommand = &original
				}
				declaredAudit, e = withPasswordCompromiseReasonReference(w, command, declaredAudit)
				if e == nil {
					success, e = featureMutationAuditsWith(ctx, p, now, "committed", declaredAudit)
				}
				w.state.featureAuditValues = declaredAudit
			}
		}
		if e != nil {
			return result, w.fail(ctx, e)
		}
		for i, record := range success {
			if e = w.StageAudit(p.audits[i].EventIndex, record); e != nil {
				return result, e
			}
		}
		if p.lifecycle != nil {
			if e = w.StageLifecycle(p.lifecycle.EventIndex, now); e != nil {
				return result, e
			}
		}
	}
	result = identity.CommandResult{Binding: p.binding, Outcome: identity.CommitOutcomeCommitted, AuditEventID: success[0].ID(), Feature: &receipt}
	if p.feature.Operation == factorResetCascadeOperation() {
		if e := admitFactorResetCascade(ctx, w, command, receipt); e != nil {
			return identity.CommandResult{}, e
		}
		copy := w.state.factorResetCascade.cascade.Clone()
		result.Cascade = &copy
	}
	if passwordCompromiseCascadeSelected(p.feature.Operation) {
		cascade, e := admitPasswordCompromiseCascade(ctx, w, command, receipt, phase)
		if e != nil {
			return identity.CommandResult{}, e
		}
		result.Cascade = &cascade
	}
	if p.feature.Operation == emailRemovalOperation() || p.feature.Operation == phoneRemovalOperation() || p.feature.Operation == phoneChangeOperation() {
		if e := admitIdentifierRemovalCascade(ctx, w); e != nil {
			return identity.CommandResult{}, e
		}
		copy := identifierRemovalProgressFor(w).cascade.Clone()
		result.Cascade = &copy
	}
	if result.Validate() != nil {
		return identity.CommandResult{}, w.fail(ctx, identity.InvalidInputError{Field: "feature_receipt"})
	}
	stored := receipt
	w.state.featureReceipt = &stored
	if _, required := phase.(FeatureCommitContributor); required {
		original := command
		w.state.featureCommitCommand = &original
	}
	return result, nil
}

func (c *Coordinator) checkFeatureCommit(w Work) (err error) {
	if !c.owns(w) || w.usable() != nil {
		return invalidWork()
	}
	if w.state.feature == nil {
		return nil
	}
	entry, err := c.registry.selectFeatureOperation(*w.state.feature)
	if err != nil {
		return w.fail(w.state.ctx, invalidPlan())
	}
	phase, required := entry.contributor.(FeatureCommitContributor)
	if !required {
		return w.checkPasswordHashUpgradeFinal()
	}
	if !w.state.featureAttempted || w.state.featureReceipt == nil || w.state.featureCommitCommand == nil || w.state.featureInvocation != nil || w.state.rows != nil {
		return w.fail(w.state.ctx, invalidWork())
	}
	w.state.featureInvocation = phase
	w.state.featureCommitting = true
	defer func() {
		w.state.featureCommitting = false
		w.state.featureInvocation = nil
		if recover() != nil {
			err = w.fail(w.state.ctx, identity.UnavailableError{})
		}
	}()
	if err = phase.CheckFeatureCommit(w.state.ctx, w, *w.state.featureCommitCommand); err != nil {
		// Never retain caller-owned diagnostic fields or text from a callback.
		switch err.(type) {
		case identity.ForbiddenError:
			err = identity.ForbiddenError{}
		case identity.ConflictError:
			err = identity.ConflictError{}
		case OAuthReauthenticationRequiredError:
			err = OAuthReauthenticationRequiredError{}
		default:
			err = identity.UnavailableError{}
		}
		return w.fail(w.state.ctx, err)
	}
	if w.state.rows != nil {
		return w.fail(w.state.ctx, invalidWork())
	}
	if w.state.feature.Operation == CurrentAddressChangeRequestOperation() {
		a := w.state.currentAddressChangeRequest
		if a == nil || !sameParticipant(a.owner, phase) || !currentAddressChangeRequestFieldsMatch(*w.state.featureCommitCommand, a.recipient, a.intent) {
			return w.fail(w.state.ctx, invalidWork())
		}
		if err := w.RequireRecipient(w.state.ctx, phase, a.recipient); err != nil {
			return err
		}
	}
	if scimManagedReconcileDryRunSelected(w.state.feature) && !w.state.scimReconcileDryRunResultConfirmed {
		return w.fail(w.state.ctx, invalidWork())
	}
	if scimManagedReconcileApplySelected(w.state.feature) {
		progress := w.state.scimReconcileApplyPreparation
		if progress == nil || !progress.confirmed || w.state.execution.reservation.plan.scimReconcileApply == nil ||
			progress.digest != w.state.execution.reservation.plan.scimReconcileApply.CandidateDigest {
			return w.fail(w.state.ctx, invalidWork())
		}
	}
	if oauthAccountAccessTokenSelected(w.state.feature) && !w.state.oauthAccessTokenCommitChecked {
		return w.fail(w.state.ctx, invalidWork())
	}
	if err := w.usable(); err != nil {
		return err
	}
	if privacyDownloadIssuanceSelected(w.state.feature) {
		if !w.state.privacyDownloadCommitChecked || w.state.issuance == nil || len(w.state.issuance.plan.Grants) != 1 ||
			!w.state.privacyDownloadArtifact.checkedAt.Before(w.state.issuance.plan.Grants[0].ExpiresAt) {
			return w.fail(w.state.ctx, identity.ForbiddenError{})
		}
	}
	if privacyDownloadConsumptionSelected(w.state.feature) {
		plan := w.state.execution.reservation.plan
		if !w.state.privacyDownloadCommitChecked || plan.capability == nil || !w.state.privacyDownloadArtifact.checkedAt.Before(plan.capability.ExpiresAt) {
			return w.fail(w.state.ctx, identity.ForbiddenError{})
		}
	}
	// A bounded native final read can still span credential expiry. Fence
	// successor authority after that work, not before it, without renewing
	// the original recipient or proof observation.
	if err := w.checkFirstPasswordFinal(); err != nil {
		return err
	}
	if w.state.feature.Operation == SSOOIDCExplicitLinkCallbackOperation() {
		return w.checkSSOOIDCExplicitLinkFinal()
	}
	if w.state.feature.Operation == OneTapLinkCallbackOperation() {
		return w.checkOneTapExplicitLinkFinal()
	}
	return w.checkPasswordHashUpgradeFinal()
}

// Restrict self-verification to the exact synchronous native phase. Clear it
// even when the contributor panics; usable Work must not revive the invocation.
func invokeFeature(p FeatureExecutionContributor, ctx context.Context, w Work, command identity.Command) (identity.FeatureReceipt, error) {
	w.state.featureInvocation = p
	w.state.featureApplying = true
	w.state.featureApplyCommand = &command
	defer func() {
		w.state.featureApplying = false
		w.state.featureApplyCommand = nil
		w.state.featureInvocation = nil
	}()
	if first := w.state.firstPassword; first != nil && first.oauth {
		owner, ok := p.(OAuthFirstPasswordContributor)
		if !ok || w.RequireOAuthFirstPasswordProofApply(ctx, owner, command) != nil {
			return identity.FeatureReceipt{}, invalidFirstPassword()
		}
		if err := owner.ConsumeOAuthFirstPasswordProof(ctx, w, command); err != nil {
			return identity.FeatureReceipt{}, err
		}
		first.proofConsumed = true
	}
	if execution := w.state.execution; execution != nil && execution.reservation != nil && execution.reservation.plan != nil && execution.reservation.plan.apiKeyVerification != nil {
		owner, ok := p.(APIKeyVerificationContributor)
		if !ok || w.state.apiKeyVerification != nil {
			return identity.FeatureReceipt{}, invalidWork()
		}
		receipt, outcome, err := owner.ApplyAPIKeyVerification(ctx, w, command)
		if err != nil {
			return identity.FeatureReceipt{}, err
		}
		if !validAPIKeyVerificationOutcome(execution.reservation.plan, outcome) {
			return identity.FeatureReceipt{}, invalidWork()
		}
		w.state.apiKeyVerification = &outcome
		return receipt, nil
	}
	return p.ApplyFeature(ctx, w, command)
}

func featureMutationAudits(ctx context.Context, p *admittedKernelPlan, now time.Time, class string) ([]audit.Record, error) {
	return featureMutationAuditsWith(ctx, p, now, class, nil)
}

// featureMutationAuditsWith is featureMutationAudits that also puts the
// feature's declared audit attributes, already copied from its original
// command, on committed records. Other classes never carry them.
func featureMutationAuditsWith(ctx context.Context, p *admittedKernelPlan, now time.Time, class string, declared map[string]string) ([]audit.Record, error) {
	if class != "committed" && len(declared) != 0 {
		return nil, invalidAudit()
	}
	if auditExportSelected(p.feature) {
		record, err := auditExportFailureRecord(ctx, p.binding, now, class)
		if err != nil {
			return nil, err
		}
		return []audit.Record{record}, nil
	}
	if class == "mfa-required" && (p.feature == nil || p.feature.Operation != oauthSigninAccountOperation()) {
		return nil, invalidAudit()
	}
	if class == "committed" && p.feature != nil && oauthCallbackDenialSelected(p.feature.Operation) {
		class = "provider-denied"
	}
	if p.apiKeyVerification != nil {
		if class == "committed" {
			return nil, invalidAudit()
		}
		authentication, err := securityMutationAuditCausation(ctx, p.binding, 0, 0, now, class, p.audits[0].EventType, p.subjectType, featureAuditTargetID(p.binding, p.feature.Operation), "protected", true, string(p.binding.CommandID))
		if err != nil {
			return nil, err
		}
		return []audit.Record{authentication}, nil
	}
	records := make([]audit.Record, len(p.audits))
	for i, a := range p.audits {
		kind, target := p.subjectType, featureTargetID(p.binding)
		if a.EventType == scimBulkApplyChildAudit {
			if p.feature == nil {
				return nil, invalidAudit()
			}
			var err error
			kind, target, err = featureAuditRecordScope(p.binding, p.feature.Operation, kind, a.EventType)
			if err != nil {
				return nil, err
			}
		}
		var before, after uint64
		if p.lifecycle != nil {
			before, after = p.lifecycle.BeforeVersion, p.lifecycle.AfterVersion
		} else if sessionBearerSelected(p.feature) {
			// A failed authorization does not establish a current source version.
			if class == "committed" {
				before, after = p.sessionBearerSourceVersion, p.sessionBearerSourceVersion
			}
		} else if scimManagedReconcileDryRunSelected(p.feature) {
			// A failed preview did not establish the requested connection revision.
			if class == "committed" {
				before, after = p.scimReconcileDryRunVersion, p.scimReconcileDryRunVersion
			}
		} else if scimManagedReconcileWithdrawalSelected(p.feature) {
			if !validSCIMManagedReconcileWithdrawalPlan(p.binding, p.snapshot()) {
				return nil, invalidPlan()
			}
			if class == "committed" {
				before = p.scimManagedReconcileWithdrawal.ContributionVersion
				after = before + 1
			}
		} else if scimManagedReconcileApplySelected(p.feature) {
			if !validSCIMManagedReconcileApplyPlan(p.binding, p.snapshot()) {
				return nil, invalidPlan()
			}
			if class == "committed" {
				before, after = p.scimReconcileApply.ConnectionVersion, p.scimReconcileApply.ConnectionVersion
			}
		} else if oauthAccountAccessTokenSelected(p.feature) {
			if class == "committed" {
				before, after = p.oauthAccountAccessTokenGeneration, p.oauthAccountAccessTokenGeneration
			}
		} else if privacyDownloadAuditOnlySelected(p.feature) && class == "committed" {
			before, after = p.privacyDownloadGeneration, p.privacyDownloadGeneration
		} else if privacyExportCancellationSelected(p.feature) && class == "committed" {
			before, after = p.privacyExportCancellationVersion, p.privacyExportCancellationVersion
		} else if breakGlassConsumeSelected(p.feature) && class == "committed" {
			// Successful use proves the bound policy revision without changing it.
			// A denial does not establish that the expected revision is current.
			before, after = p.ssoBreakGlassPolicyVersion, p.ssoBreakGlassPolicyVersion
		} else if !breakGlassAuditOnlySelected(p.feature) && !privacyDownloadAuditOnlySelected(p.feature) && !privacyExportCancellationSelected(p.feature) && (p.scimBulkDenial == 0 || class == "committed") {
			return nil, invalidPlan()
		}
		record, err := securityMutationAuditCausationWith(ctx, p.binding, before, after, now, class, a.EventType, kind, target, a.RetentionClass, true, "", declared)
		if err != nil {
			return nil, err
		}
		records[i] = record
	}
	return records, nil
}

func featureOutcome(b identity.CommandBinding, f *identity.FeatureOperation, outcome identity.CommitOutcome, retry time.Duration) identity.CommandResult {
	r := identity.CommandResult{Binding: b, Outcome: outcome, RetryAfter: retry}
	if f != nil {
		r.Feature = &identity.FeatureReceipt{Operation: *f}
	}
	return r
}
