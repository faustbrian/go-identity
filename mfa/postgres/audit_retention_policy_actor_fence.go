package mfapostgres

import (
	"context"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

// RequireAuditRetentionPolicyActorTOTPSessionFactor fences the human actor's
// original confirmed TOTP enrollment and factor generation during the exact
// native Audit retention-policy update Apply or final commit invocation. The
// authenticated session owner must supply its retained factor ID/versions, not
// request-supplied values, after ordered subject locks; it must separately fence
// current actor primary and authorization, session possession, CSRF and freshness
// in the same Work. Propagate every error to abort. Locks remain with the
// coordinator until commit/abort. This guard grants no authorization, reads no
// secret, renews no proof and changes neither factor nor retention-policy state.
func RequireAuditRetentionPolicyActorTOTPSessionFactor(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, command identity.Command, actor identity.UserID, factorID string, expected TOTPSessionFactorState) error {
	if ctx == nil || expected.EnrollmentVersion == 0 || expected.AuthorityVersion == 0 {
		return invalidAuthority()
	}
	if err := identity.CallerCause(ctx); err != nil {
		return err
	}
	if err := w.RequireFeatureExecutionCommand(ctx, owner, command); err != nil {
		return invalidAuthority()
	}
	binding, registration, lifecycle, err := w.FeatureScope(owner)
	if err != nil || !auditRetentionPolicyActorTOTPScopeMatches(command, binding, registration, lifecycle, actor) {
		return invalidAuthority()
	}
	if _, err := identity.ParseCommandID(factorID); err != nil {
		return invalidAuthority()
	}
	return requireTOTPSessionFactor(ctx, w, binding, actor, factorID, expected)
}

func auditRetentionPolicyActorTOTPScopeMatches(command identity.Command, binding identity.CommandBinding, registration kernel.FeatureRegistration, lifecycle kernel.LifecyclePlan, actor identity.UserID) bool {
	if registration != kernel.AuditRetentionPolicyUpdateRegistration() {
		return false
	}
	// The native Audit policy owner targets the deployment-wide policy, not
	// the human actor or the audit_retention_policy lifecycle subject type.
	if binding.ActorKind != authorization.SubjectUser || binding.UserID != actor || identity.UserID(binding.ActorID) != actor ||
		binding.RecordID != "deployment" || binding.ValidateFor(registration.Operation) != nil {
		return false
	}
	if _, err := identity.ParseSubjectID(string(actor)); err != nil {
		return false
	}
	if _, err := identity.ParseSubjectID(string(binding.TenantID)); err != nil {
		return false
	}
	spec, ok := command.Feature()
	if !ok || spec.Binding != binding || spec.Operation != registration.Operation {
		return false
	}
	if lifecycle.EventType != "identity.audit_retention.policy_changed.v1" || lifecycle.EventIndex != 0 || lifecycle.BeforeVersion == 0 ||
		lifecycle.BeforeVersion == ^uint64(0) || lifecycle.AfterVersion != lifecycle.BeforeVersion+1 {
		return false
	}
	// Audit's closed schema validates the complete policy proposal; this fence
	// preserves that owner's expected predecessor without renewing authority.
	for _, field := range spec.Fields {
		if field.Name == "policy.expected-version" {
			return field.Value.Kind == identity.FeatureUint64 && field.Value.Uint64 == lifecycle.BeforeVersion
		}
	}
	return false
}
