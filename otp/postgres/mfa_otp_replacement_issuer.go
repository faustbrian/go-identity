package postgres

import identity "github.com/faustbrian/go-identity"

// NewMFAOTPReplacementIssuer explicitly selects the existing enrollment OTP
// engine for a retained native factor-replacement ceremony. It preserves
// PurposeMFA, the enrollment send/confirmation schemas, original primary
// provenance, and the original ceremony's deadline. Ordinary enrollment remains
// a distinct profile and cannot restore this owner's generated custody.
//
// Completed password/MFA sessions may supply original primary expectations;
// these expectations grant no admission. The actual MFA replacement phase must
// fence its retained predecessor, action proof, successor and named verified
// recipient inside the same protected Work. Persist enforces that native phase
// guard. Construction performs no IO; borrowed dependencies remain immutable.
func NewMFAOTPReplacementIssuer(c MFAEnrollmentIssuerConfig) (*MFAEnrollmentIssuer, error) {
	issuer, err := NewMFAEnrollmentIssuer(c)
	if err != nil {
		return nil, err
	}
	configuration, err := sessionIssuanceConfiguration(issuer.store, c.Session, c.Policy, "identity-otp-mfa-replacement-owner-v1\x00")
	if err != nil {
		return nil, err
	}
	issuer.store.session.otpReplacement = true
	issuer.configuration = configuration
	return issuer, nil
}

func otpReplacementEnrollmentBinding(b identity.CommandBinding) bool {
	return b.SchemaVersion == 1 &&
		(b.OperationID == "identity.mfa.otp-send" && b.SchemaID == "mfa-otp-send" ||
			b.OperationID == "identity.mfa.otp-verify" && b.SchemaID == "mfa-otp-enrollment-confirm")
}
