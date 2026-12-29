package mfapostgres

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"io"
	"time"

	auth "github.com/faustbrian/go-authentication/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
)

const maximumFactorVerificationRecordBytes = 32768

// Original signed evidence is distinct from the current owner epoch. Only the
// native factor issuer may persist this record after locking and verifying the
// active factor. The epoch is trusted immutable MFA storage metadata, not a
// portable signed claim or a renewable authorization lease. Authentication's
// existing evidence-key validator authenticates Original; the protected
// consumer separately locks current factor authority and the one-use record.
type factorVerificationRecord struct {
	Schema                 uint32
	Original               auth.SignedReauthenticationRecord
	FactorAuthorityVersion uint64
	// OrganizationID is the one organization a security-key step-up proof
	// (schema 4) is bound to. Every other schema leaves it empty, so their
	// canonical encoding is unchanged.
	OrganizationID string `json:",omitempty"`
	// TargetFactorID is the one factor a security-key factor-management or
	// disable proof (schema 4, identity.mfa.factor-update or
	// identity.mfa.disable) may change. Every other record leaves it empty,
	// so their canonical encoding is unchanged.
	TargetFactorID string `json:",omitempty"`
}

func (factorVerificationRecord) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("mfapostgres.factorVerificationRecord(redacted)"))
}

// This codec validates the closed native TOTP management profile, not the
// signature or current account/session/factor. Native issuance and one-use
// admission remain separate protected transitions; callers cannot insert
// evidence merely by constructing this private representation.
func encodeFactorVerificationRecord(r factorVerificationRecord) ([]byte, error) {
	return encodeNativeFactorVerificationRecord(r, 1, "totp")
}

// The explicit OTP profile has different storage/issuance ownership. Its
// schema discriminator prevents existing TOTP readers from reinterpreting it.
func encodeOTPFactorVerificationRecord(r factorVerificationRecord) ([]byte, error) {
	if r.Original.Proof.Proof.Purpose == "identity.mfa.recovery-regenerate" {
		return encodeNativeFactorVerificationRecord(r, 3, "otp")
	}
	return encodeNativeFactorVerificationRecord(r, 2, "otp")
}

// The security-key step-up profile is schema 4: an organization owner action
// proof bound to one organization, or a factor-management proof bound to one
// factor, never readable as a TOTP or OTP record.
func encodeSecurityKeyFactorVerificationRecord(r factorVerificationRecord) ([]byte, error) {
	return encodeNativeFactorVerificationRecord(r, 4, "security-key")
}

func encodeNativeFactorVerificationRecord(r factorVerificationRecord, schema uint32, method string) ([]byte, error) {
	bad := func() ([]byte, error) { return nil, invalidAuthority() }
	p := r.Original.Proof
	profile := schema == 1 && method == "totp" || (schema == 2 || schema == 3) && method == "otp" || schema == 4 && method == "security-key"
	purpose := nativeFactorEvidencePurpose(p.Proof.Purpose)
	switch method {
	case "otp":
		purpose = otpProofPurpose(schema, p.Proof.Purpose)
	case "security-key":
		// An owner action proof binds one organization and no factor; a
		// factor-management or disable proof binds one factor and no
		// organization.
		_, targetErr := identity.ParseCommandID(r.TargetFactorID)
		purpose = organizationStepUpAction(p.Proof.Purpose) && securityKeyStepUpOrganization(r.OrganizationID) && r.TargetFactorID == "" ||
			(p.Proof.Purpose == mfa.SecurityKeyFactorUpdatePurpose || p.Proof.Purpose == mfa.SecurityKeyDisablePurpose) && r.OrganizationID == "" && targetErr == nil
	}
	if method != "security-key" && (r.OrganizationID != "" || r.TargetFactorID != "") {
		return bad()
	}
	if !profile || r.Schema != schema || r.FactorAuthorityVersion == 0 || p.Proof.Method != method || p.Proof.Assurance != auth.AssuranceMultiFactor || !purpose || p.Action != string(p.Proof.Purpose) || p.Proof.ExpiresAt.Sub(p.Proof.IssuedAt) > 5*time.Minute || r.Original.ProofVersion != 1 || len(r.Original.Signature) != ed25519.SignatureSize {
		return bad()
	}
	if _, err := identity.ParseCommandID(string(p.Proof.ID)); err != nil {
		return bad()
	}
	if _, err := identity.ParseCommandID(r.Original.CredentialID); err != nil {
		return bad()
	}
	for _, id := range []string{p.Proof.Tenant, p.Proof.Subject} {
		if _, err := identity.ParseIdentifierID(id); err != nil {
			return bad()
		}
	}
	if _, err := mfa.NewContinuationProof(p); err != nil {
		return bad()
	}
	if _, err := r.Original.SigningBytes(); err != nil {
		return bad()
	}
	wire, err := json.Marshal(r)
	if err != nil || len(wire) == 0 || len(wire) > maximumFactorVerificationRecordBytes {
		return bad()
	}
	return wire, nil
}

func nativeFactorEvidencePurpose(p auth.Purpose) bool {
	switch p {
	case "identity.mfa.recovery-regenerate", "identity.mfa.factor-update", "identity.mfa.disable", "identity.email.change-request", "identity.mfa.trusted-device-revoke":
		return true
	case "identity.organization.archive", "identity.organization.restore", "identity.organization.delete", "identity.organization.owner-transfer":
		return true
	default:
		return false
	}
}

func decodeFactorVerificationRecord(id auth.ProofID, tenant, user string, wire []byte) (factorVerificationRecord, error) {
	return decodeNativeFactorVerificationRecord(id, tenant, user, wire, 1, "totp")
}

func decodeSecurityKeyFactorVerificationRecord(id auth.ProofID, tenant, user string, wire []byte) (factorVerificationRecord, error) {
	return decodeNativeFactorVerificationRecord(id, tenant, user, wire, 4, "security-key")
}

func decodeOTPFactorVerificationRecord(id auth.ProofID, tenant, user string, wire []byte) (factorVerificationRecord, error) {
	r, err := decodeNativeFactorVerificationRecord(id, tenant, user, wire, 2, "otp")
	if err == nil {
		return r, nil
	}
	return decodeNativeFactorVerificationRecord(id, tenant, user, wire, 3, "otp")
}

func decodeNativeFactorVerificationRecord(id auth.ProofID, tenant, user string, wire []byte, schema uint32, method string) (factorVerificationRecord, error) {
	bad := func() (factorVerificationRecord, error) {
		return factorVerificationRecord{}, invalidAuthority()
	}
	if len(wire) == 0 || len(wire) > maximumFactorVerificationRecordBytes {
		return bad()
	}
	var r factorVerificationRecord
	d := json.NewDecoder(bytes.NewReader(wire))
	d.DisallowUnknownFields()
	if d.Decode(&r) != nil || d.Decode(new(any)) != io.EOF || r.Original.Proof.Proof.ID != id || r.Original.Proof.Proof.Tenant != tenant || r.Original.Proof.Proof.Subject != user {
		return bad()
	}
	canonical, err := encodeNativeFactorVerificationRecord(r, schema, method)
	if err != nil || !bytes.Equal(canonical, wire) {
		return bad()
	}
	return r, nil
}

// otpProofSchema is the OTP proof record schema an action's proof uses:
// recovery regeneration has its own schema 3, every other action schema 2.
func otpProofSchema(action auth.Purpose) uint32 {
	if action == "identity.mfa.recovery-regenerate" {
		return 3
	}
	return 2
}

// otpProofPurpose reports whether an OTP proof record of schema holds
// purpose. Schema 2 keeps factor-update and disable and adds the
// organization owner actions OTP may prove (not delete); schema 3 is
// recovery regeneration alone.
func otpProofPurpose(schema uint32, purpose auth.Purpose) bool {
	switch schema {
	case 2:
		return purpose == "identity.mfa.factor-update" || purpose == "identity.mfa.disable" || otpOrganizationStepUpAction(purpose)
	case 3:
		return purpose == "identity.mfa.recovery-regenerate"
	default:
		return false
	}
}

// securityKeyStepUpOrganization bounds the organization a security-key
// step-up proof is bound to: 1 to 128 visible ASCII bytes, as the mfa
// request contract requires. It names, and authorizes, nothing.
func securityKeyStepUpOrganization(id string) bool {
	if len(id) == 0 || len(id) > 128 {
		return false
	}
	for i := range len(id) {
		if id[i] < 0x21 || id[i] > 0x7e {
			return false
		}
	}
	return true
}
