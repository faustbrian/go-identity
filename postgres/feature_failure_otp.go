package postgres

import (
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

// otpIssuanceOperations are the exact native feature operations whose Work
// may journal FeatureFailureOTPSendLimited: issuances through a send family
// whose owner maps the refusal to a typed wait. Today that is the OTP owner's
// own send, for a user or an anonymous flow, and the email OTP password reset
// request; other issuing owners join as they map it.
var otpIssuanceOperations = []identity.FeatureOperation{
	{Owner: "identity/otp", OperationID: "identity.otp.send", SchemaID: "identity-otp-send", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired},
	{Owner: "identity/otp", OperationID: "identity.otp.send", SchemaID: "identity-otp-send-preauth", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired, SubjectRequirement: identity.FeatureSubjectAnonymousFlow},
	// A suppressed send charges the same family without issuing, so an
	// unknown recipient is limited exactly as a real one.
	{Owner: "identity/otp", OperationID: "identity.otp.send", SchemaID: "identity-otp-send-suppressed", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordOmitted},
	{Owner: "identity/otp", OperationID: "identity.otp.send", SchemaID: "identity-otp-send-preauth-suppressed", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordOmitted, SubjectRequirement: identity.FeatureSubjectAnonymousFlow},
	// The email OTP password reset request, run by the password owner; it
	// charges the same family whether or not the address has an account.
	identity.OTPPasswordResetRequestOperation(),
	// The phone signup verification send; a number already taken charges
	// the same family without issuing.
	{Owner: "identity/phone", OperationID: "identity.phone.send-verification", SchemaID: "identity.phone.send-verification.signup.native-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired, SubjectRequirement: identity.FeatureSubjectAnonymousFlow},
	// The native phone password reset request and its suppressed twin for a
	// number without an eligible account; both charge the number's family.
	{Owner: "identity/phone", OperationID: "identity.phone.password-reset-request", SchemaID: "identity.phone.password-reset-request.native-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired},
	PhonePasswordResetSuppressedRequestOperation(),
	// The MFA OTP sends: enrollment and active step-up for a signed-in user,
	// and the login challenge's send for an anonymous flow.
	otpMFAEnrollmentSendOperation,
	otpMFAStepUpSendOperation,
	otpMFALoginSendOperation,
}

var (
	otpMFAEnrollmentSendOperation = identity.FeatureOperation{Owner: "identity/mfa", OperationID: "identity.mfa.otp-send", SchemaID: "mfa-otp-send", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
	otpMFAStepUpSendOperation     = identity.FeatureOperation{Owner: "identity/mfa", OperationID: "identity.mfa.otp-send", SchemaID: "mfa-otp-step-up-send", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
	otpMFALoginSendOperation      = identity.FeatureOperation{Owner: "identity/mfa", OperationID: "identity.mfa.otp-send", SchemaID: "mfa-otp-send", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired, SubjectRequirement: identity.FeatureSubjectAnonymousFlow}
)

// OTPSendLimitedOperation reports whether op may journal
// FeatureFailureOTPSendLimited; owners pin their send operations with it.
func OTPSendLimitedOperation(op identity.FeatureOperation) bool { return otpIssuanceOperation(op) }

func otpIssuanceOperation(op identity.FeatureOperation) bool {
	for _, known := range otpIssuanceOperations {
		if op == known {
			return true
		}
	}
	return false
}

// otpSendLimitedActor admits the actors OTP issuance runs for: a user, API
// key or service account acting on exactly the subject op requires, a user
// for FeatureSubjectUser and an anonymous flow for FeatureSubjectAnonymousFlow.
// Only FeatureFailureOTPSendLimited accepts an anonymous-flow binding; every
// other user-actor code still requires a user actor.
func otpSendLimitedActor(op identity.FeatureOperation, b identity.CommandBinding) bool {
	switch b.ActorKind {
	case authorization.SubjectUser, authorization.SubjectAPIKey, authorization.SubjectServiceAccount:
	case authorization.SubjectGroup:
		return false
	default:
		return false
	}
	switch op.SubjectRequirement {
	case identity.FeatureSubjectUser:
		return b.UserID != "" && b.AnonymousFlowID == ""
	case identity.FeatureSubjectAnonymousFlow:
		return b.AnonymousFlowID != "" && b.UserID == ""
	case identity.FeatureSubjectRecord:
		return false
	default:
		return false
	}
}

// otpSendLimitedSubject reports whether a Work's plan subject type is one an
// OTP send of op journals under: an issuance's challenge, a suppressed send's
// request, or with public auditing the authentication attempt (and, for a
// suppressed send for a user, that user).
func otpSendLimitedSubject(op identity.FeatureOperation, subjectType string, b identity.CommandBinding) bool {
	if op == otpMFAEnrollmentSendOperation || op == otpMFAStepUpSendOperation || op == otpMFALoginSendOperation {
		// An MFA send's plan subject is the factor it sends for.
		return subjectType == "factor"
	}
	if op == identity.OTPPasswordResetRequestOperation() {
		// The reset request plan's subject is the user, for a real and a
		// suppressed reset alike.
		return subjectType == "user"
	}
	if subjectType == "authentication_attempt" {
		return true
	}
	if op.RecordRequirement == identity.FeatureRecordRequired {
		return subjectType == "otp_challenge"
	}
	return subjectType == "otp_request" || subjectType == "user" && b.UserID != ""
}
