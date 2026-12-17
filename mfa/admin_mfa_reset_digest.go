package mfa

import (
	"crypto/sha256"
	"encoding/json"

	identity "github.com/faustbrian/go-identity"
)

// Field order/case and default JSON escaping preserve the version-1 retained
// approval wire from adminMFAResetApprovalOriginal.digest. This dedicated DTO
// must not inherit the public intent/spec's forbidden serialization methods.
type adminMFAResetCanonicalIntent struct {
	Version          uint8
	Operation        string
	Tenant           string
	TargetUser       string
	Administrator    string
	Approver         string
	Target           uint8
	Factor           string
	AuthorityVersion uint64
	Reason           string
}

// Digest explicitly binds the complete immutable reset intent, including its
// sensitive reason, using the original version-1 canonical encoding. It is not
// authentication, independently approved custody, a portable proof or permission
// to reset. Zero/invalid intents return only a zero digest and a redacted error.
// Normal formatting, logging and JSON/text export remain forbidden/redacted.
// The temporary encoding is cleared and is never returned to the caller.
func (i AdminMFAResetIntent) Digest() ([32]byte, error) {
	if err := i.Validate(); err != nil {
		return [32]byte{}, err
	}
	s := i.spec
	wire, err := json.Marshal(adminMFAResetCanonicalIntent{
		Version:          1,
		Operation:        "identity.admin.mfa-reset",
		Tenant:           string(s.TenantID),
		TargetUser:       string(s.UserID),
		Administrator:    string(s.AdministratorID),
		Approver:         string(s.ApproverID),
		Target:           uint8(s.Target),
		Factor:           string(s.FactorID),
		AuthorityVersion: s.ExpectedAuthorityVersion,
		Reason:           s.Reason,
	})
	if err != nil {
		return [32]byte{}, identity.InvalidInputError{Field: "admin_mfa_reset"}
	}
	defer clear(wire)
	return sha256.Sum256(wire), nil
}
