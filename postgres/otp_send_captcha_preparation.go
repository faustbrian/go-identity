package postgres

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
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

// OTPSendCaptchaIssuanceID derives the sole distinct CAPTCHA issuance identity
// for one original anonymous pre-auth identity.otp.send command. Issued and
// suppressed sends of the same command derive the same identity, so CAPTCHA
// custody cannot reveal whether a recipient exists. The OTP owner must still
// require the selected proof; this identity grants no authority or retry.
func OTPSendCaptchaIssuanceID(b identity.CommandBinding) (identity.CommandID, error) {
	if b.ValidateFor(otpSendPreAuthOperation()) != nil && b.ValidateFor(otpSendPreAuthSuppressedOperation()) != nil {
		return "", invalidPreparation()
	}
	// Canonical tenant and command IDs exclude the separator. Keep this action's
	// issuance distinct from signup, reset, magic-link and signin proofs.
	digest := sha256.Sum256([]byte("identity-otp-send-captcha-issuance-v1\x00" + string(b.TenantID) + "\x00" + string(b.CommandID)))
	id, err := identity.ParseCommandID(base64.RawURLEncoding.EncodeToString(digest[:16]))
	if err != nil || id == b.CommandID {
		return "", invalidPreparation()
	}
	return id, nil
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
	id, err := OTPSendCaptchaIssuanceID(b)
	return err == nil && p.CaptchaEvidence.IssuanceCommandID == string(id) && validateCaptchaEvidencePlan(b, p) == nil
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
