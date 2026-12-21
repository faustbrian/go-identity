package postgres

import (
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

const captchaConfigurationSuccessorProfile = "identity-captcha-configuration-successor-2-to-3-v1"

// Select only the reviewed configuration successor, never a generic revision
// policy for the shared disable/secret guard. Verifier-pair validation and
// retained predecessor evidence remain with the existing native risk owner.
func validCaptchaConfigurationSuccessorPlan(binding identity.CommandBinding, plan CommandPlan) bool {
	return plan.CaptchaConfigurationSuccessor && plan.Feature != nil && *plan.Feature == CaptchaSiteConfigurationChangeRegistration() &&
		binding.ActorKind == authorization.SubjectServiceAccount && binding.UserID == "" && binding.AnonymousFlowID == "" &&
		plan.SubjectType == "captcha_site" && plan.Lifecycle != nil && plan.Lifecycle.EventType == string(identity.LifecycleCaptchaConfigurationChangedV1) &&
		plan.Lifecycle.EventIndex == 0 && plan.Lifecycle.BeforeVersion == 2 && plan.Lifecycle.AfterVersion == 3 &&
		validCanonicalLifecycleID(plan.Lifecycle.CanonicalEventID, binding.CommandID) &&
		plan.Capability == nil && plan.CapabilityIssuance == nil && plan.Delivery == nil && plan.RiskEvidence == nil &&
		plan.CommandCounters == nil && plan.CaptchaEvidence == nil && !plan.CaptchaReplayReservation && plan.OTP == nil
}

func captchaConfigurationSuccessorCommand(command identity.Command) bool {
	spec, ok := command.Feature()
	if !ok || spec.Operation != identity.CaptchaSiteConfigurationChangeOperation() {
		return false
	}
	revisions := 0
	for _, field := range spec.Fields {
		if field.Name == "site.revision" {
			if field.Value.Kind != identity.FeatureUint64 || field.Value.Uint64 != 2 {
				return false
			}
			revisions++
		}
	}
	return revisions == 1
}
