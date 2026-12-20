package delivery

// MessagePurpose is immutable message provenance, not authentication or a
// template/content classifier. Native queues project their original admitted
// message purpose. Empty retains the legacy unclassified Attempt profile.
type MessagePurpose string

// These are the seven existing delivery-purpose values emitted by
// identity/otp.prepareSend from its closed Purpose profile. Do not infer them
// from a subject, recipient, rendered body or an unregistered otp- prefix.
const (
	MessagePurposeOTPSignin            MessagePurpose = "otp-signin"
	MessagePurposeOTPEmailVerification MessagePurpose = "otp-email-verification"
	MessagePurposeOTPPhoneVerification MessagePurpose = "otp-phone-verification"
	MessagePurposeOTPPasswordReset     MessagePurpose = "otp-password-reset"
	MessagePurposeOTPEmailChange       MessagePurpose = "otp-email-change"
	MessagePurposeOTPMFA               MessagePurpose = "otp-mfa"
	MessagePurposeOTPStepUp            MessagePurpose = "otp-step-up"
)

// IsOTP reports membership in the exact existing native OTP delivery profile.
// It is selection metadata for an isolated test capture, not proof of issuance,
// current code validity, recipient ownership, authorization or provider delivery.
func (p MessagePurpose) IsOTP() bool {
	switch p {
	case MessagePurposeOTPSignin, MessagePurposeOTPEmailVerification, MessagePurposeOTPPhoneVerification, MessagePurposeOTPPasswordReset,
		MessagePurposeOTPEmailChange, MessagePurposeOTPMFA, MessagePurposeOTPStepUp:
		return true
	default:
		return false
	}
}
