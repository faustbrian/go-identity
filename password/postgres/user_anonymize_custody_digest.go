package passwordpostgres

import (
	"crypto/sha256"

	"github.com/faustbrian/go-identity/password"
)

// CustodyDigest correlates the exact retained committed signed password record,
// including its original typed-intent audience and proof expiry. It exports no
// authentication material and grants no authorization. Preparing the same record
// again does not change this digest; current session activity and observation
// time are not inputs. Zero admission denies.
func (a UserAnonymizePrimaryAdmission) CustodyDigest() ([32]byte, error) {
	if a.primary.custody == nil {
		return [32]byte{}, password.ErrPasswordWork
	}
	record, err := encodeReauthenticationRecord(a.primary.custody().record)
	if err != nil {
		return [32]byte{}, err
	}
	defer clear(record)

	digest := sha256.New()
	_, _ = digest.Write([]byte("identity.user.anonymize.password-custody.v1\x00"))
	_, _ = digest.Write(record)
	return [32]byte(digest.Sum(nil)), nil
}
