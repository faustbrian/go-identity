package mfapostgres

import (
	"context"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

// RequirePrivacyArchiveHoldActorTOTPSessionFactor fences the human actor's
// original confirmed TOTP enrollment and factor generation during the exact
// native archive-hold place/release Apply or final commit invocation. The factor
// belongs to the command actor, not necessarily the archive's target subject.
// The authenticated session owner must supply its retained factor ID/versions,
// not request-supplied values, after ordered subject locks; it must separately
// fence current actor primary and authorization, session possession, CSRF and
// freshness in the same Work. Propagate every error to abort. Locks remain with
// the coordinator until commit/abort. This guard grants no authorization, reads
// no secret, renews no proof and changes neither factor nor hold state.
func RequirePrivacyArchiveHoldActorTOTPSessionFactor(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, command identity.Command, actor identity.UserID, factorID string, expected TOTPSessionFactorState) error {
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
	if err != nil || !privacyArchiveHoldActorTOTPScopeMatches(command, binding, registration, lifecycle, actor) {
		return invalidAuthority()
	}
	if _, err := identity.ParseCommandID(factorID); err != nil {
		return invalidAuthority()
	}
	return requireTOTPSessionFactor(ctx, w, binding, actor, factorID, expected)
}

func privacyArchiveHoldActorTOTPScopeMatches(command identity.Command, binding identity.CommandBinding, registration kernel.FeatureRegistration, lifecycle kernel.LifecyclePlan, actor identity.UserID) bool {
	var event string
	switch registration {
	case kernel.PrivacyArchiveHoldPlaceRegistration():
		event = "privacy.archive_hold_placed.v1"
	case kernel.PrivacyArchiveHoldReleaseRegistration():
		event = "privacy.archive_hold_released.v1"
	default:
		return false
	}
	if binding.ActorKind != authorization.SubjectUser || identity.UserID(binding.ActorID) != actor ||
		binding.RecordID != string(binding.UserID) || binding.ValidateFor(registration.Operation) != nil {
		return false
	}
	if _, err := identity.ParseSubjectID(string(actor)); err != nil {
		return false
	}
	if _, err := identity.ParseSubjectID(string(binding.TenantID)); err != nil {
		return false
	}
	if _, err := identity.ParseSubjectID(string(binding.UserID)); err != nil {
		return false
	}
	spec, ok := command.Feature()
	if !ok || spec.Binding != binding || spec.Operation != registration.Operation {
		return false
	}
	if lifecycle.EventType != event || lifecycle.EventIndex != 0 || lifecycle.BeforeVersion == 0 ||
		lifecycle.BeforeVersion == ^uint64(0) || lifecycle.AfterVersion != lifecycle.BeforeVersion+1 {
		return false
	}
	// The closed kernel owner validates the complete hold schema; this fence
	// preserves its original subject-hold predecessor rather than renewing it.
	for _, field := range spec.Fields {
		if field.Name == "archive-hold.expected-version" {
			return field.Value.Kind == identity.FeatureUint64 && field.Value.Uint64 == lifecycle.BeforeVersion
		}
	}
	return false
}
