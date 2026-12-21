package postgres

import identity "github.com/faustbrian/go-identity"

// Select the closed structural declaration without enabling preparation,
// mutation, OTP reservation or a replacement session/pre-auth owner. The
// existing execution gates stay closed until the complete native profile exists.
func emailOTPResetConsumptionPlan(plan CommandPlan) bool {
	return plan.Feature != nil && plan.Feature.Operation == identity.OTPPasswordResetOperation() &&
		plan.SubjectType == "credential" && plan.Capability != nil && plan.Capability.Purpose == "identity.otp.password-reset" && plan.Capability.MaxUses == 1 &&
		plan.OTP != nil && plan.OTP.Mode == OTPConsume && plan.RiskEvidence == nil && plan.CommandCounters == nil &&
		plan.CaptchaEvidence == nil && !plan.CaptchaReplayReservation
}
