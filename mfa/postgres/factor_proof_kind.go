package mfapostgres

import auth "github.com/faustbrian/go-authentication/v3"

// factorProofKind is the native step-up that issued a one-use factor proof:
// it selects the proof's storage, issuing purpose, method and record codec.
// A consumer of one kind never reads or consumes another kind's proofs.
type factorProofKind uint8

const (
	factorProofTOTP factorProofKind = iota + 1
	factorProofOTP
	factorProofSecurityKey
)

// factorProofKindFor keeps the original TOTP/OTP selection of callers that
// choose between those two kinds only.
func factorProofKindFor(otp bool) factorProofKind {
	if otp {
		return factorProofOTP
	}
	return factorProofTOTP
}

// table is the kind's proof storage.
func (k factorProofKind) table() string {
	switch k {
	case factorProofTOTP:
		return "identity_mfa.factor_verifications"
	case factorProofOTP:
		return "identity_mfa.otp_factor_verifications"
	case factorProofSecurityKey:
		return "identity_mfa.security_key_factor_verifications"
	default:
		return ""
	}
}

// issuer is the native verify operation that writes the kind's proofs.
func (k factorProofKind) issuer() string {
	switch k {
	case factorProofTOTP:
		return "identity.mfa.totp-verify"
	case factorProofOTP:
		return "identity.mfa.otp-verify"
	case factorProofSecurityKey:
		return "identity.mfa.security-key-step-up-verify"
	default:
		return ""
	}
}

// method is the authentication method the kind's proofs carry.
func (k factorProofKind) method() string {
	switch k {
	case factorProofTOTP:
		return "totp"
	case factorProofOTP:
		return "otp"
	case factorProofSecurityKey:
		return "security-key"
	default:
		return ""
	}
}

func (k factorProofKind) encode(r factorVerificationRecord) ([]byte, error) {
	switch k {
	case factorProofTOTP:
		return encodeFactorVerificationRecord(r)
	case factorProofOTP:
		return encodeOTPFactorVerificationRecord(r)
	case factorProofSecurityKey:
		return encodeSecurityKeyFactorVerificationRecord(r)
	default:
		return nil, invalidAuthority()
	}
}

func (k factorProofKind) decode(id auth.ProofID, tenant, user string, wire []byte) (factorVerificationRecord, error) {
	switch k {
	case factorProofTOTP:
		return decodeFactorVerificationRecord(id, tenant, user, wire)
	case factorProofOTP:
		return decodeOTPFactorVerificationRecord(id, tenant, user, wire)
	case factorProofSecurityKey:
		return decodeSecurityKeyFactorVerificationRecord(id, tenant, user, wire)
	default:
		return factorVerificationRecord{}, invalidAuthority()
	}
}
