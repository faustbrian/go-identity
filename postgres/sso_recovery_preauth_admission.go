package postgres

import (
	"context"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

// RequireActiveSSORecoveryPreAuthRecipient takes the identity lifecycle lock
// for the recipient frozen in the exact anonymous browser issuance command.
// Only the registered native session apply phase may call it. It admits no
// other pre-auth profile and does not authenticate the actor or the grant.
// Terminal outcome recovery does not use this fresh-issuance check.
func (w Work) RequireActiveSSORecoveryPreAuthRecipient(ctx context.Context, owner FeatureExecutionContributor, command identity.Command) error {
	if err := w.RequireFeatureCommand(ctx, owner, command); err != nil {
		return err
	}
	binding, registration, transition, err := w.FeatureScope(owner)
	spec, ok := command.Feature()
	if err != nil || !ok {
		return w.fail(ctx, invalidWork())
	}
	recipient := ssoRecoveryPreAuthRecipient(binding, registration, transition, spec)
	if recipient == "" {
		return w.fail(ctx, invalidWork())
	}
	// Admission to anonymization changes this same row to nonactive while
	// holding its write lock. Do not bind a new epoch to anonymous issuance;
	// redemption has its own independent, exact user-authority check.
	return w.requireLockedActiveUserStatus(ctx, binding.TenantID, recipient, 0)
}

func ssoRecoveryPreAuthRecipient(binding identity.CommandBinding, registration FeatureRegistration, transition LifecyclePlan, spec identity.FeatureCommandSpec) identity.UserID {
	// These are the frozen session.PreAuthIssueOperation and PreAuthSSORecovery
	// discriminants; the kernel cannot import the downstream session module.
	operation := identity.FeatureOperation{Owner: "identity/session", OperationID: "identity.session.preauth-issue", SchemaID: "session-preauth-issue-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired, SubjectRequirement: identity.FeatureSubjectAnonymousFlow}
	participant := ContributorDescriptor{Owner: "identity/session/postgres", ContractID: "identity.session.store", Version: 1}
	if registration != (FeatureRegistration{Operation: operation, Contributor: participant}) || spec.Operation != operation || spec.Binding != binding ||
		transition != (LifecyclePlan{EventType: "session.preauth-issued.v1", AfterVersion: 1}) || binding.ValidateFor(operation) != nil ||
		binding.ActorKind != authorization.SubjectServiceAccount || binding.RecordID != binding.AnonymousFlowID {
		return ""
	}
	var action, purpose, recipient identity.FeatureValue
	for _, field := range spec.Fields {
		switch field.Name {
		case "flow.action":
			action = field.Value
		case "flow.purpose":
			purpose = field.Value
		case "flow.sso-recovery.recipient":
			recipient = field.Value
		}
	}
	const ssoRecoveryPurpose = 2
	if action.Kind != identity.FeatureText || action.Text != "identity.sso.break-glass.consume" || purpose.Kind != identity.FeatureUint64 || purpose.Uint64 != ssoRecoveryPurpose || recipient.Kind != identity.FeatureText {
		return ""
	}
	user := identity.User{TenantID: binding.TenantID, ID: identity.UserID(recipient.Text), Status: identity.StatusActive, Version: 1}
	if user.Validate(binding.TenantID) != nil {
		return ""
	}
	return user.ID
}
