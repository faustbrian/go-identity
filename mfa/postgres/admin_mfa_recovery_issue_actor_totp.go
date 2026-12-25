package mfapostgres

import (
	"bytes"
	"context"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	kernel "github.com/faustbrian/go-identity/postgres"
)

func adminMFARecoveryIssueActorOperation() identity.FeatureOperation {
	return identity.FeatureOperation{Owner: "identity/mfa", OperationID: "identity.admin.mfa-recovery-issue", SchemaID: "mfa-admin-recovery-issue", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired,
		VersionPolicy: identity.FeatureVersionSequentialOrUnchanged}
}

func adminMFARecoveryIssueApprovalActorOperation() identity.FeatureOperation {
	return identity.FeatureOperation{Owner: "identity/mfa", OperationID: "identity.mfa.admin-recovery-issue-approval", SchemaID: "mfa-admin-recovery-issue-approval", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
}

// AdminMFARecoveryIssueActorIntentField binds the full typed issuance intent to
// either named native actor invocation. This is a command field, not evidence
// of authentication, independent approval or reset commit. It issues no command
// and registers no operation. The native composition must include it exactly
// once alongside its own original actor/session and approval bindings.
func AdminMFARecoveryIssueActorIntentField(intent mfa.AdminMFARecoveryIssueIntent) (identity.FeatureField, error) {
	digest, err := intent.Digest()
	if err != nil {
		return identity.FeatureField{}, err
	}
	return identity.FeatureField{Name: "admin.mfa.recovery.issue.intent.digest", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: digest[:]}}, nil
}

// RequireAdminMFARecoveryIssueActorTOTP fences only the named native recovery
// issuance/capture actor's original password+TOTP factor. The independently
// authenticated session owner must supply its original factor ID and versions
// after holding the ordered actor directory, credential and authorization
// fences. Only the exact registered native MFA owner and original execution
// command may borrow Work, including commit checks. No policy Allow, approval,
// reset-commit proof, capability or session is produced. No audit/lifecycle event
// is inferred: that declaration belongs to the future composed native owner.
// Every returned error must abort the owning native callback/transaction.
func RequireAdminMFARecoveryIssueActorTOTP(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, command identity.Command, intent mfa.AdminMFARecoveryIssueIntent, actor identity.UserID, factorID string, expected TOTPSessionFactorState) error {
	if ctx == nil || intent.Validate() != nil || expected.EnrollmentVersion == 0 || expected.AuthorityVersion == 0 {
		return invalidAuthority()
	}
	if err := identity.CallerCause(ctx); err != nil {
		return err
	}
	if _, err := identity.ParseCommandID(factorID); err != nil {
		return invalidAuthority()
	}
	if err := w.RequireFeatureExecutionCommand(ctx, owner, command); err != nil {
		return err
	}
	binding, registration, _, err := w.FeatureScope(owner)
	if err != nil || !adminMFARecoveryIssueActorTOTPScopeMatches(command, binding, registration, intent, actor) {
		return invalidAuthority()
	}
	return requireTOTPSessionFactor(ctx, w, binding, actor, factorID, expected)
}

func adminMFARecoveryIssueActorTOTPScopeMatches(command identity.Command, binding identity.CommandBinding, feature kernel.FeatureRegistration, intent mfa.AdminMFARecoveryIssueIntent, actor identity.UserID) bool {
	if intent.Validate() != nil || feature.Contributor != (kernel.ContributorDescriptor{Owner: "identity/mfa/postgres", ContractID: "identity.mfa", Version: 1}) {
		return false
	}
	if binding.ValidateFor(feature.Operation) != nil || binding.ActorKind != authorization.SubjectUser || identity.UserID(binding.ActorID) != actor {
		return false
	}
	s := intent.Spec()
	if binding.TenantID != s.TenantID || binding.UserID != s.UserID || binding.CommandID == s.ResetCommandID {
		return false
	}
	switch feature.Operation {
	case adminMFARecoveryIssueApprovalActorOperation():
		if binding.ActorID != s.ApproverID || actor == s.UserID || binding.RecordID != string(binding.CommandID) {
			return false
		}
	case adminMFARecoveryIssueActorOperation():
		if binding.ActorID != s.AdministratorID || binding.RecordID != string(s.UserID) {
			return false
		}
	default:
		return false
	}
	spec, ok := command.Feature()
	if !ok || spec.Binding != binding || spec.Operation != feature.Operation {
		return false
	}
	expected, err := AdminMFARecoveryIssueActorIntentField(intent)
	if err != nil {
		return false
	}
	found := false
	for _, field := range spec.Fields {
		if field.Name != expected.Name {
			continue
		}
		if found || field.Value.Kind != identity.FeatureBytes || !bytes.Equal(field.Value.Bytes, expected.Value.Bytes) {
			return false
		}
		found = true
	}
	return found
}
