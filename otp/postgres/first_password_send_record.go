package postgres

import (
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/otp"
)

const firstPasswordSendRequestPrefix = "identity-otp-first-password-email-request-v1\x00"
const firstPasswordIssuanceRecordPrefix = "identity-otp-first-password-email-issuance-v1\x00"

func firstPasswordIssuanceBinding(b identity.CommandBinding, action otp.OTPFirstPasswordBinding) bool {
	return b.UserID != "" && b.ActorID == action.ActorID && b.ActorKind == action.ActorKind && b.PolicyID == action.PolicyID && b.PolicyVersion == action.PolicyVersion
}

// Old continuation framing is byte-for-byte unchanged. Only the new private
// prefixes select this length-bounded canonical source/action record.
func appendSelectedSendContinuation(out []byte, c otp.Continuation) []byte {
	if _, _, selected := firstPasswordAuthorization(c); !selected {
		return appendSendContinuation(out, c)
	}
	b, _ := c.Bindings()
	wire, err := encodeFirstPasswordContinuation(c)
	if err != nil {
		return nil
	}
	out = appendAuthorityText(out, b.Scope.TenantID)
	out = appendAuthorityText(out, b.Scope.SubjectID)
	out = appendAuthorityText(out, string(wire))
	clear(wire)
	return out
}

func readFirstPasswordSendContinuation(r *recordReader) (otp.Continuation, error) {
	tenant, user, wire := r.text(128), r.text(128), r.text(8192)
	if !r.ok {
		return otp.Continuation{}, ErrInvalidCommand
	}
	return decodeFirstPasswordContinuation([]byte(wire), identity.TenantID(tenant), identity.UserID(user))
}
