package mfapostgres

import (
	"context"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

// RequireAuditLegalHoldActorTOTPSessionFactor fences the human actor's
// original confirmed TOTP enrollment and factor generation during the exact
// native audit legal-hold create, update or release Apply or final commit
// invocation, with the same contract as
// RequireAuditRetentionPolicyActorTOTPSessionFactor. The owner must supply the
// retained factor ID and versions from the authenticated session, never from
// the request. It grants no authorization and changes no hold or factor state.
func RequireAuditLegalHoldActorTOTPSessionFactor(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, command identity.Command, actor identity.UserID, factorID string, expected TOTPSessionFactorState) error {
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
	if err != nil || !auditLegalHoldActorTOTPScopeMatches(command, binding, registration, lifecycle, actor) {
		return invalidAuthority()
	}
	if _, err := identity.ParseCommandID(factorID); err != nil {
		return invalidAuthority()
	}
	return requireTOTPSessionFactor(ctx, w, binding, actor, factorID, expected)
}

func auditLegalHoldLifecycle(registration kernel.FeatureRegistration) (event string, create bool, ok bool) {
	switch registration {
	case kernel.AuditRetentionLegalHoldCreateRegistration():
		return "identity.audit_retention.legal_hold_created.v1", true, true
	case kernel.AuditRetentionLegalHoldUpdateRegistration():
		return "identity.audit_retention.legal_hold_updated.v1", false, true
	case kernel.AuditRetentionLegalHoldReleaseRegistration():
		return "identity.audit_retention.legal_hold_released.v1", false, true
	}
	return "", false, false
}

func auditLegalHoldActorTOTPScopeMatches(command identity.Command, binding identity.CommandBinding, registration kernel.FeatureRegistration, lifecycle kernel.LifecyclePlan, actor identity.UserID) bool {
	event, create, ok := auditLegalHoldLifecycle(registration)
	if !ok {
		return false
	}
	// The hold owner targets the hold ID, not the human actor.
	if binding.ActorKind != authorization.SubjectUser || binding.UserID != actor || identity.UserID(binding.ActorID) != actor ||
		binding.RecordID == "" || binding.ValidateFor(registration.Operation) != nil {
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
	if lifecycle.EventType != event || lifecycle.EventIndex != 0 || create != (lifecycle.BeforeVersion == 0) ||
		lifecycle.BeforeVersion == ^uint64(0) || lifecycle.AfterVersion != lifecycle.BeforeVersion+1 {
		return false
	}
	// Audit's closed schema validates the complete hold input; this fence
	// preserves that owner's expected predecessor without renewing authority.
	for _, field := range spec.Fields {
		if field.Name == "hold.expected-version" {
			return field.Value.Kind == identity.FeatureUint64 && field.Value.Uint64 == lifecycle.BeforeVersion
		}
	}
	return false
}
