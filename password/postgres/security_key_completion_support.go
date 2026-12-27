package passwordpostgres

import (
	"bytes"
	"encoding/json"
	"io"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/risk"
)

// securityKeyStoredAdmission is the retained protected-provider admission of
// a security-key completion's prepared output.
type securityKeyStoredAdmission risk.PreparedProtectedProviderAdmission

// securityKeyContinuationInstant returns the instant at which a completion
// step that read now judges a continuation, and whether the continuation is
// current. now is database time inside kernel work and application time in
// admission checks; the password-primary continuation and pre-auth flow are
// stamped by the application clock, so the step is judged at
// identity.DeadlineInstant(now, issuedAt, more...).
func securityKeyContinuationInstant(now, issuedAt, expiresAt, primaryExpiresAt time.Time, more ...time.Time) (time.Time, bool) {
	at, err := identity.DeadlineInstant(now, append([]time.Time{issuedAt}, more...)...)
	if err != nil || !at.Before(expiresAt) || !at.Before(primaryExpiresAt) {
		return time.Time{}, false
	}
	return at, true
}

// decodeSecurityKeyCompletionJSON decodes exactly one canonical JSON value
// with no unknown fields into target.
func decodeSecurityKeyCompletionJSON(wire []byte, target any) error {
	if len(wire) == 0 || len(wire) > 65536 {
		return invalidSecurityKeyCompletion()
	}
	d := json.NewDecoder(bytes.NewReader(wire))
	d.DisallowUnknownFields()
	if d.Decode(target) != nil || d.Decode(new(any)) != io.EOF {
		return invalidSecurityKeyCompletion()
	}
	canonical, err := json.Marshal(target)
	defer clear(canonical)
	if err != nil || !bytes.Equal(canonical, wire) {
		return invalidSecurityKeyCompletion()
	}
	return nil
}
