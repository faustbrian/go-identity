package postgres

import (
	"crypto/sha256"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
)

// This is the closed issuance declaration shared by the existing kernel reset,
// channel and approval guards, not the reset or approval-capture operation.
func adminMFARecoveryIssueRegistration() kernel.FeatureRegistration {
	return kernel.FeatureRegistration{
		Contributor: kernel.ContributorDescriptor{Owner: "identity/mfa/postgres", ContractID: "identity.mfa", Version: 1},
		Operation: identity.FeatureOperation{Owner: "identity/mfa", OperationID: adminMFARecoveryIssueAction,
			SchemaID: "mfa-admin-recovery-issue", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired,
			VersionPolicy: identity.FeatureVersionSequentialOrUnchanged},
	}
}

// Request-key correlation precedes reads of mutable authority. The typed intent
// already binds the exact channel descriptor and reset generation; current
// directory epochs belong to the original command, not a refreshed retry key.
func adminMFARecoveryIssueRequestIntent(intent mfa.AdminMFARecoveryIssueIntent, approval mfa.AdminMFARecoveryIssueApprovalReference, policyID string, policyVersion uint64) (identity.RequestIntent, error) {
	if intent.Validate() != nil || approval.Validate() != nil || !scopeID(policyID) || policyVersion == 0 || approval.ID() == intent.Spec().ResetCommandID {
		return identity.RequestIntent{}, identity.InvalidInputError{Field: "admin_mfa_recovery_issue"}
	}
	op := adminMFARecoveryIssueRegistration().Operation
	actor, err := mfapg.AdminMFARecoveryIssueActorIntentField(intent)
	if err != nil {
		return identity.RequestIntent{}, err
	}
	locator := sha256.Sum256(append([]byte("identity.admin.mfa-recovery-issue.approval-locator.v1\x00"), []byte(approval.ID())...))
	return identity.NewRequestIntent([]identity.FeatureField{
		actor,
		{Name: "issue.approval-locator-digest", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: locator[:]}},
		transferTextField("issue.operation", op.OperationID),
		transferTextField("issue.schema", op.SchemaID),
		{Name: "issue.schema-version", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: uint64(op.SchemaVersion)}},
		transferTextField("issue.record", string(intent.Spec().UserID)),
		transferTextField("issue.policy", policyID),
		{Name: "issue.policy-version", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: policyVersion}},
	})
}

func adminMFARecoveryIssueBinding(commandID identity.CommandID, intent mfa.AdminMFARecoveryIssueIntent, approval mfa.AdminMFARecoveryIssueApprovalReference, policyID string, policyVersion uint64) (identity.CommandBinding, error) {
	if _, err := adminMFARecoveryIssueRequestIntent(intent, approval, policyID, policyVersion); err != nil {
		return identity.CommandBinding{}, err
	}
	s, op := intent.Spec(), adminMFARecoveryIssueRegistration().Operation
	b := identity.CommandBinding{CommandID: commandID, TenantID: s.TenantID, UserID: s.UserID,
		ActorID: s.AdministratorID, ActorKind: authorization.SubjectUser, OperationID: op.OperationID,
		SchemaID: op.SchemaID, SchemaVersion: op.SchemaVersion, PolicyID: policyID, PolicyVersion: policyVersion,
		CorrelationID: string(commandID), RecordID: string(s.UserID)}
	if err := b.ValidateFor(op); err != nil {
		return identity.CommandBinding{}, err
	}
	if commandID == approval.ID() || commandID == s.ResetCommandID {
		return identity.CommandBinding{}, identity.InvalidInputError{Field: "admin_mfa_recovery_issue"}
	}
	return b, nil
}

// Construction freezes correlation only. Native Work must establish current
// actor/approval/reset/channel authority before capability or delivery effects.
func adminMFARecoveryIssueCommand(binding identity.CommandBinding, intent mfa.AdminMFARecoveryIssueIntent, approval mfa.AdminMFARecoveryIssueApprovalReference, target kernel.UserAuthorityAdmission) (identity.Command, kernel.AdminMFARecoveryIssueChannel, error) {
	deny := func(err error) (identity.Command, kernel.AdminMFARecoveryIssueChannel, error) {
		return identity.Command{}, kernel.AdminMFARecoveryIssueChannel{}, err
	}
	expected, err := adminMFARecoveryIssueBinding(binding.CommandID, intent, approval, binding.PolicyID, binding.PolicyVersion)
	if err != nil {
		return deny(err)
	}
	if binding != expected {
		return deny(identity.ForbiddenError{})
	}
	s := intent.Spec()
	digest, err := intent.Digest()
	if err != nil {
		return deny(err)
	}
	selected, err := kernel.NewAdminMFARecoveryIssueChannel(s.TenantID, s.UserID, digest, kernel.VerifiedIdentifierAdmission{
		IdentifierID: s.IdentifierID, Kind: s.IdentifierKind, IdentifierVersion: s.IdentifierVersion, VerificationVersion: s.VerificationVersion, User: target,
	})
	if err != nil {
		return deny(err)
	}
	actor, err := mfapg.AdminMFARecoveryIssueActorIntentField(intent)
	if err != nil {
		return deny(err)
	}
	consumption, err := mfapg.AdminMFARecoveryIssueApprovalConsumptionField(binding, approval, intent)
	if err != nil {
		return deny(err)
	}
	reset, err := kernel.AdminMFARecoveryIssueOriginalResetField(binding, s.ResetCommandID, s.ResetFactorAuthorityVersion, s.ResetCascadeID, s.ResetCascadeGeneration)
	if err != nil {
		return deny(err)
	}
	channel, err := kernel.AdminMFARecoveryIssueChannelField(selected)
	if err != nil {
		return deny(err)
	}
	command, err := identity.NewFeatureCommand(identity.FeatureCommandSpec{Binding: binding, Operation: adminMFARecoveryIssueRegistration().Operation,
		Fields: []identity.FeatureField{actor, consumption, reset, channel,
			{Name: "admin.mfa.recovery.issue.factor-generation", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: s.ResetFactorAuthorityVersion}},
		},
	})
	if err != nil {
		return deny(err)
	}
	return command, selected, nil
}
