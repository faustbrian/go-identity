package postgres

import (
	"bytes"
	"strings"

	identity "github.com/faustbrian/go-identity"
)

func otpSendPreAuthOperation() identity.FeatureOperation {
	return identity.FeatureOperation{Owner: "identity/otp", OperationID: "identity.otp.send", SchemaID: "identity-otp-send-preauth",
		SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired, SubjectRequirement: identity.FeatureSubjectAnonymousFlow}
}

func otpSendPreAuthSuppressedOperation() identity.FeatureOperation {
	op := otpSendPreAuthOperation()
	op.SchemaID += "-suppressed"
	op.RecordRequirement = identity.FeatureRecordOmitted
	return op
}

func otpSendCaptchaOperation(op identity.FeatureOperation) bool {
	return op == otpSendPreAuthOperation() || op == otpSendPreAuthSuppressedOperation()
}

func otpSendCaptchaSelected(p CommandPlan) bool {
	return p.Feature != nil && otpSendCaptchaOperation(p.Feature.Operation) && p.CaptchaEvidence != nil
}

// The selected public pre-auth Send profile only: issued sends add delivery,
// suppressed sends add none. Neither may add any other one-use effect.
func validOTPSendCaptchaPlan(b identity.CommandBinding, p CommandPlan) bool {
	if !otpSendCaptchaSelected(p) || p.Feature.Contributor != otpDescriptor() || b.ValidateFor(p.Feature.Operation) != nil ||
		b.UserID != "" || b.AnonymousFlowID == "" || p.SubjectType != "authentication_attempt" || p.Lifecycle == nil ||
		p.Capability != nil || p.CapabilityIssuance != nil || p.OTP != nil || p.RiskEvidence != nil ||
		p.CommandCounters != nil || p.CaptchaReplayReservation || p.SignupAcceptance || p.SignupCaptchaRequired ||
		p.MagicLinkRequestAcceptance || p.MagicLinkRegistration != nil || p.PhoneSignupRequestAcceptance {
		return false
	}
	switch p.Feature.Operation {
	case otpSendPreAuthOperation():
		if *p.Lifecycle != (LifecyclePlan{EventType: "otp.sent.v1", AfterVersion: 1}) || p.Delivery == nil {
			return false
		}
	default:
		if *p.Lifecycle != (LifecyclePlan{EventType: "otp.send.accepted.v1"}) || p.Delivery != nil {
			return false
		}
	}
	// Each admission attempt verifies under its own issuance identity, so a
	// rejected token never burns the send's idempotency key. The final plan
	// still binds exactly one signed use to this consuming command.
	return validateCaptchaEvidencePlan(b, p) == nil
}

func otpSendCaptchaField(f identity.FeatureField) bool {
	return f.Name == "captcha" || strings.HasPrefix(f.Name, "captcha.")
}

// The original command never carries CAPTCHA custody. A suppressed send has no
// generated issuance, so its final command must keep every original field. The
// native OTP and risk owners separately parse their complete projections.
func sameOTPSendCaptchaIntent(original, generated identity.Command) bool {
	a, ok := original.Feature()
	z, restored := generated.Feature()
	if !ok || !restored || !otpSendCaptchaOperation(a.Operation) || a.Binding != z.Binding || a.Operation != z.Operation {
		return false
	}
	for _, field := range a.Fields {
		if otpSendCaptchaField(field) {
			return false
		}
	}
	captcha := false
	for _, field := range z.Fields {
		captcha = captcha || otpSendCaptchaField(field)
	}
	if !captcha {
		return false
	}
	if a.Operation == otpSendPreAuthOperation() {
		return true
	}
	position := 0
	for _, field := range z.Fields {
		if otpSendCaptchaField(field) {
			continue
		}
		if position >= len(a.Fields) || a.Fields[position].Name != field.Name {
			return false
		}
		old, e := encodeFeatureValue(a.Fields[position].Value)
		value, err := encodeFeatureValue(field.Value)
		if e != nil || err != nil || !bytes.Equal(old, value) {
			return false
		}
		position++
	}
	return position == len(a.Fields)
}
