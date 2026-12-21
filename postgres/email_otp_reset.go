package postgres

import identity "github.com/faustbrian/go-identity"

// Select only the compound native reset, never a generic code check or an
// ordinary emailed-link proof. Each native owner still authenticates its own
// original custody and current authority through the existing Work.
func emailOTPResetConsumptionPlan(plan CommandPlan) bool {
	return plan.Feature != nil && plan.Feature.Operation == identity.OTPPasswordResetOperation() &&
		plan.SubjectType == "credential" && plan.Capability != nil && plan.Capability.Purpose == "identity.otp.password-reset" && plan.Capability.MaxUses == 1 &&
		plan.OTP != nil && plan.OTP.Mode == OTPConsume && plan.RiskEvidence == nil && plan.CommandCounters == nil &&
		plan.CaptchaEvidence == nil && !plan.CaptchaReplayReservation
}
