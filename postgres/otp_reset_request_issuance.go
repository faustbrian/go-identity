package postgres

import (
	"encoding/hex"
	"strconv"

	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
)

// Recipient admission is shared, but privacy/history classification is not.
// Keep passwordResetRequestOperation limited to the ordinary link profile.
func resetRecipientIssuanceRequestOperation(op identity.FeatureOperation) bool {
	return passwordResetRequestOperation(op) || op == identity.OTPPasswordResetRequestOperation()
}

func otpResetRequestScope(b identity.CommandBinding, feature *FeatureRegistration, subject string, life *LifecyclePlan) bool {
	op := identity.OTPPasswordResetRequestOperation()
	if feature == nil || feature.Operation != op || feature.Contributor != (ContributorDescriptor{Owner: "identity/password/postgres", ContractID: "identity.password", Version: 1}) ||
		b.ValidateFor(op) != nil || b.UserID != "" || b.AnonymousFlowID == "" || b.RecordID != "" || subject != "user" ||
		life == nil || *life != (LifecyclePlan{EventType: "otp.password-reset.requested.v1"}) {
		return false
	}
	_, err := identity.ParsePreAuthTransactionID(b.AnonymousFlowID)
	return err == nil
}

func validOTPResetRequestDeclaration(b identity.CommandBinding, plan CommandPlan) bool {
	return otpResetRequestScope(b, plan.Feature, plan.SubjectType, plan.Lifecycle) &&
		len(plan.Audits) == 1 && plan.Audits[0].EventType == b.OperationID && plan.Audits[0].RetentionClass == "protected" &&
		plan.Capability == nil && plan.OTP == nil &&
		plan.RiskEvidence == nil && plan.CommandCounters == nil && plan.CaptchaEvidence == nil && !plan.CaptchaReplayReservation &&
		!plan.CaptchaConfigurationSuccessor && !plan.SignupAcceptance && !plan.SignupCaptchaRequired && !plan.PhoneSignupRequestAcceptance && !plan.MagicLinkRequestAcceptance
}

func validOTPResetRecipientIssuance(b identity.CommandBinding, plan CommandPlan) bool {
	i := plan.CapabilityIssuance
	return validOTPResetRequestDeclaration(b, plan) && validCapabilityIssuancePlan(i) && i.ResetRecipientUserID != "" &&
		i.RegistrationUserID == "" && i.MagicLinkRecipientUserID == "" && i.MFAContinuationUserID == "" && i.RequiredPasswordChangeUserID == "" &&
		len(i.Grants) == 1 && i.Grants[0].Purpose == "identity.otp.password-reset"
}

func validOTPResetRequestDelivery(b identity.CommandBinding, plan CommandPlan) bool {
	if plan.Delivery == nil {
		return true
	}
	if !validOTPResetRecipientIssuance(b, plan) || !validDeliveryPlan(plan.Delivery) || len(plan.Delivery.Intents) != 1 {
		return false
	}
	d := plan.Delivery.Intents[0]
	return d.Purpose == "otp-password-reset" && d.SubjectID == b.AnonymousFlowID && !d.ExpiresAt.After(plan.CapabilityIssuance.Grants[0].ExpiresAt)
}

// The native browser/factor owners still authenticate their opaque bindings.
// Kernel only compares original request and primary recipient versions here.
func otpResetIssuancePayload(s *workState, p capability.Payload) bool {
	r := s.resetRecipient.recipient
	b := s.binding
	if p.Operation != identity.OTPPasswordResetOperation().OperationID || p.Caveats["password.reset-profile"] != "email-otp-v1" ||
		p.Caveats["password.otp.flow"] != b.AnonymousFlowID || p.Caveats["password.otp.challenge"] != string(b.CommandID) ||
		r.Verification.Version == 0 || p.Caveats["password.otp.verification-version"] != strconv.FormatUint(r.Verification.Version, 10) ||
		p.Caveats["password.otp.policy-version"] != strconv.FormatUint(b.PolicyVersion, 10) {
		return false
	}
	factor := p.Caveats["password.factor-version"]
	version, err := strconv.ParseUint(factor, 10, 64)
	if err != nil || version == 0 || factor != strconv.FormatUint(version, 10) {
		return false
	}
	browser := p.Caveats["password.otp.browser-binding"]
	if len(browser) != 64 {
		return false
	}
	decoded, err := hex.DecodeString(browser)
	if err != nil || hex.EncodeToString(decoded) != browser {
		return false
	}
	var present byte
	for _, v := range decoded {
		present |= v
	}
	return present != 0
}

func resetRecipientPreparationClaim(q claimRequest) bool {
	return q.purpose == passwordResetRequestOutputPurpose || q.feature != nil && *q.feature == identity.OTPPasswordResetRequestOperation() && q.purpose == identity.OTPPasswordResetRequestOperation().OperationID
}
