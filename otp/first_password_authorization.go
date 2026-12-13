package otp

import (
	"encoding/binary"
	"fmt"
	"io"
	"strings"
	"time"

	authorization "github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

// OTPFirstPasswordBinding retains the original self-user action target, policy
// epoch and exclusive proof ceiling for the fixed identity.password.set action.
// It is structural custody, not an action authorization, verified code, proof
// or one-use outcome. ActorID must equal the original session user and ActorKind
// must be SubjectUser. TargetID is 1..256 UTF-8 bytes without controls; PolicyID
// is 1..128 with the same bound and PolicyVersion is positive. Times follow
// ChallengeSpec's microsecond-exact bounds. The deadline must be later than
// IssuedAt and cannot exceed the source session's original lifetime at that
// sample. The actual issued challenge also retains its existing profile TTL.
// Native owners must supply authenticated original policy/time, not client input.
type OTPFirstPasswordBinding struct {
	ActorID             identity.ActorID
	ActorKind           authorization.SubjectKind
	TargetID, PolicyID  string
	PolicyVersion       uint64
	IssuedAt, ExpiresAt time.Time
}

type otpFirstPasswordAuthorization struct {
	original session.Session
	binding  OTPFirstPasswordBinding
}

// NewOTPFirstPasswordAuthorization explicitly freezes a complete single-factor
// email-OTP-origin session for first-password email step-up custody. Phone OTP,
// ordinary verified, anonymous, MFA, organization and passkey sources do not
// enter this profile; other source methods need a separate explicit selection.
// The old NewBoundSessionAuthorization and its bytes are unchanged. Copies
// share immutable state and support concurrent reads; input strings are copied.
// No IO, clock read, proof, permission, freshness renewal or credential is created.
//
// The native consumer must separately authorize the fresh action, authenticate
// the actual source bearer and exact verified identifiers against primary state,
// retain the original deadline, and consume the new OTP atomically with the
// actual Password operation. Neither source possession nor this constructor
// supplies any of those guarantees. Historical login OTP expiry is preserved
// provenance, not the issued session's lifetime or a new proof deadline.
func NewOTPFirstPasswordAuthorization(original session.Session, b OTPFirstPasswordBinding) (FlowAuthorization, error) {
	s, err := original.Bindings()
	if err != nil || s.Authentication.Kind != session.AuthenticationOTP || original.MFAAuthentication() != (session.MFAAuthentication{}) {
		return FlowAuthorization{}, ErrInvalidAuthorization
	}
	if b.ActorKind != authorization.SubjectUser || string(b.ActorID) != string(s.UserID) || !boundedText(b.TargetID, 256, false) || !boundedText(b.PolicyID, 128, false) || b.PolicyVersion == 0 {
		return FlowAuthorization{}, ErrInvalidAuthorization
	}
	if !challengeTime(b.IssuedAt) || !challengeTime(b.ExpiresAt) || !b.ExpiresAt.After(b.IssuedAt) {
		return FlowAuthorization{}, ErrInvalidAuthorization
	}
	if provenance, err := original.OTPAuthentication().Bindings(); err != nil || provenance.IdentifierKind != identity.IdentifierEmail {
		return FlowAuthorization{}, ErrInvalidAuthorization
	}
	lifetime, err := original.Lifetime(b.IssuedAt)
	if err != nil || b.ExpiresAt.After(lifetime.ExpiresAt) {
		return FlowAuthorization{}, ErrInvalidAuthorization
	}
	b.ActorID = identity.ActorID(strings.Clone(string(b.ActorID)))
	b.TargetID, b.PolicyID = strings.Clone(b.TargetID), strings.Clone(b.PolicyID)
	b.IssuedAt, b.ExpiresAt = b.IssuedAt.UTC(), b.ExpiresAt.UTC()
	return FlowAuthorization{spec: FlowAuthorizationSpec{Kind: FlowAuthorizationOTPFirstPassword, AuthenticatedSessionID: s.SessionID}, firstPassword: &otpFirstPasswordAuthorization{original: original, binding: b}}, nil
}

// OTPFirstPasswordSession returns original structural source/action custody only
// for the explicitly selected first-password arm. Ordinary session/pre-auth/MFA
// accessors remain absent for this arm. The projection is caller-owned; changing
// it cannot alter retained immutable state. It grants no authentication,
// authorization or right to compare/consume an OTP. Never log or export it.
func (a FlowAuthorization) OTPFirstPasswordSession() (session.Session, OTPFirstPasswordBinding, bool) {
	if a.spec.Kind != FlowAuthorizationOTPFirstPassword || a.firstPassword == nil {
		return session.Session{}, OTPFirstPasswordBinding{}, false
	}
	return a.firstPassword.original, a.firstPassword.binding, true
}

func appendOTPFirstPasswordAuthorization(out []byte, original session.Session, b OTPFirstPasswordBinding) []byte {
	out = appendSessionAuthorization(out, original)
	p, _ := original.OTPAuthentication().Bindings()
	for _, value := range []string{"identity.password.set", string(b.ActorID), string(b.ActorKind), b.TargetID, b.PolicyID,
		b.IssuedAt.Format(time.RFC3339Nano), b.ExpiresAt.Format(time.RFC3339Nano),
		string(p.CommandID), string(p.SendCommandID), p.ChallengeID, p.AttemptID, string(p.IdentifierID), string(p.IdentifierKind),
		p.AuthenticatedAt.UTC().Format(time.RFC3339Nano), p.ValidUntil.UTC().Format(time.RFC3339Nano)} {
		out = binary.BigEndian.AppendUint16(out, uint16(len(value)))
		out = append(out, value...)
	}
	for _, value := range []uint64{b.PolicyVersion, p.IdentifierVersion, p.VerificationVersion} {
		out = binary.BigEndian.AppendUint64(out, value)
	}
	return out
}

// The ordinary code-profile TTL still owns the issued lifetime. This selected
// action adds only its immutable earlier ceiling and disallows metered checks;
// it never creates a second allowance, time source or challenge policy.
func validOTPFirstPasswordChallenge(c Continuation, checks CheckPolicySpec, issuedAt, expiresAt time.Time) bool {
	if c.state == nil {
		return false
	}
	_, b, selected := c.state.bindings.Authorization.OTPFirstPasswordSession()
	if !selected {
		return true
	}
	return !checks.Enabled && !issuedAt.Before(b.IssuedAt) && !expiresAt.After(b.ExpiresAt)
}

// Format redacts original action, policy and deadline correlation.
func (OTPFirstPasswordBinding) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "otp.OTPFirstPasswordBinding(redacted)")
}

// MarshalJSON rejects implicit original-action custody export.
func (OTPFirstPasswordBinding) MarshalJSON() ([]byte, error) { return nil, ErrSensitiveSerialization }

// MarshalText rejects implicit original-action custody export.
func (OTPFirstPasswordBinding) MarshalText() ([]byte, error) { return nil, ErrSensitiveSerialization }
