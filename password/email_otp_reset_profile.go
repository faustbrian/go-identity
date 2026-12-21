package password

import (
	"encoding/hex"
	"fmt"
	"io"
	"maps"
	"strconv"
	"time"

	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
)

// EmailOTPResetGrantSpec retains the ordinary canonical emailed reset scope and
// its additional selected email-code/browser binding. ChallengeID must equal
// Reset.OriginCommandID; FlowID must be a different canonical original browser.
// VerificationVersion and PolicyVersion are positive original generations.
// BrowserBinding is the nonzero OTP-owned authorization commitment over the
// complete original browser record, including nonce, cookie digest and timeline.
// Native owners derive these values; they are not public request parameters or
// evidence of verification, current factor state or permission to reset.
type EmailOTPResetGrantSpec struct {
	Reset               ResetGrantSpec
	FlowID              identity.PreAuthTransactionID
	ChallengeID         identity.CommandID
	VerificationVersion uint64
	PolicyVersion       uint64
	BrowserBinding      [32]byte
}

// EmailOTPResetProfile freezes the exact selected email-code reset capability
// profile. It retains recovery_path=emailed_password_reset, but the distinct
// signed purpose and marker prevent either ordinary link reset or selected code
// reset from accepting the other's grant. Its native-hidden proof must be
// synchronously encrypted under original request custody, never disclosed as a
// second public credential. Signature and one-use state remain capability-owned;
// OTP, current authority, password and required session effects must commit in
// one coordinator transaction. Copies share immutable state and support reads.
type EmailOTPResetProfile struct{ base ResetProfile }

// NewEmailOTPResetProfile freezes existing reset policy with an additional
// maximum lifetime of ten minutes, the OTP owner's maximum challenge ceiling.
// Callbacks select the trusted internal consumption endpoint, not a public
// redirect; native request/HTTP input must not choose one. No IO, clocks,
// cryptographic signing, proof transfer or consumption occurs. Zero denies.
func NewEmailOTPResetProfile(c ResetProfileConfig) (EmailOTPResetProfile, error) {
	if c.MaximumLifetime > 10*time.Minute {
		return EmailOTPResetProfile{}, ErrInvalidReset
	}
	base, err := NewResetProfile(c)
	if err != nil {
		return EmailOTPResetProfile{}, err
	}
	return EmailOTPResetProfile{base: base}, nil
}

// Payload derives only original selected issuance intent without an ID or proof.
// The durable issuer signs it and independently authenticates exact provenance.
// The common password, verified identifier and factor epochs are retained;
// callback intent stays keyed and no raw cookie, mailbox or code is added.
func (p EmailOTPResetProfile) Payload(s EmailOTPResetGrantSpec) (capability.Payload, error) {
	if p.base.state == nil {
		return capability.Payload{}, ErrInvalidReset
	}
	return p.payload(s, p.base.state.current)
}

func (p EmailOTPResetProfile) payload(s EmailOTPResetGrantSpec, version uint32) (capability.Payload, error) {
	if p.base.state == nil || s.Reset.FactorVersion == 0 || s.ChallengeID != s.Reset.OriginCommandID || string(s.FlowID) == string(s.ChallengeID) || s.VerificationVersion == 0 || s.PolicyVersion == 0 || s.BrowserBinding == ([32]byte{}) {
		return capability.Payload{}, ErrInvalidReset
	}
	if _, err := identity.ParsePreAuthTransactionID(string(s.FlowID)); err != nil {
		return capability.Payload{}, ErrInvalidReset
	}
	result, err := p.base.payload(s.Reset, version)
	if err != nil {
		return capability.Payload{}, err
	}
	result.Operation = identity.OTPPasswordResetOperation().OperationID
	result.Caveats["password.reset-profile"] = "email-otp-v1"
	result.Caveats["password.otp.flow"] = string(s.FlowID)
	result.Caveats["password.otp.challenge"] = string(s.ChallengeID)
	result.Caveats["password.otp.verification-version"] = strconv.FormatUint(s.VerificationVersion, 10)
	result.Caveats["password.otp.policy-version"] = strconv.FormatUint(s.PolicyVersion, 10)
	result.Caveats["password.otp.browser-binding"] = hex.EncodeToString(s.BrowserBinding[:])
	return result, nil
}

// Authorize checks a genuinely verified grant against complete original intent
// and the explicit time. It does not verify a signature, inspect current owners,
// compare a code, reserve a proof or authorize a password write. Retained keys
// preserve original callback intent without renewing any version or deadline.
// Unknown/extra caveats, ordinary link/phone grants and exclusive expiry deny.
func (p EmailOTPResetProfile) Authorize(g capability.Grant, s EmailOTPResetGrantSpec, now time.Time) error {
	got := g.Payload()
	version, err := strconv.ParseUint(got.Caveats["password.binding-key-version"], 10, 32)
	if err != nil || now.IsZero() || now.Before(s.Reset.IssuedAt) || !now.Before(s.Reset.ExpiresAt) || got.ID == "" {
		return ErrInvalidReset
	}
	want, err := p.payload(s, uint32(version))
	if err != nil {
		return ErrInvalidReset
	}
	if got.Version != want.Version || got.Issuer != want.Issuer || len(got.Audiences) != 1 || got.Audiences[0] != want.Audiences[0] || got.Subject != want.Subject || got.Bearer || got.Resource != want.Resource || got.Operation != want.Operation || got.Tenant != want.Tenant || got.CorrelationID != want.CorrelationID || got.MaxUses != 1 || !got.IssuedAt.Equal(want.IssuedAt) || !got.NotBefore.Equal(want.NotBefore) || !got.ExpiresAt.Equal(want.ExpiresAt) || !maps.Equal(got.Caveats, want.Caveats) {
		return ErrInvalidReset
	}
	return nil
}

// Format hides private original recovery scope for every diagnostic verb.
func (EmailOTPResetGrantSpec) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "password.EmailOTPResetGrantSpec(redacted)")
}

// MarshalJSON rejects implicit export of private original recovery scope.
func (EmailOTPResetGrantSpec) MarshalJSON() ([]byte, error) { return nil, ErrSensitiveSerialization }

// MarshalText rejects implicit export of private original recovery scope.
func (EmailOTPResetGrantSpec) MarshalText() ([]byte, error) { return nil, ErrSensitiveSerialization }

// Format hides trusted profile configuration for every diagnostic verb.
func (EmailOTPResetProfile) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "password.EmailOTPResetProfile(redacted)")
}

// MarshalJSON rejects implicit export of profile configuration.
func (EmailOTPResetProfile) MarshalJSON() ([]byte, error) { return nil, ErrSensitiveSerialization }

// MarshalText rejects implicit export of profile configuration.
func (EmailOTPResetProfile) MarshalText() ([]byte, error) { return nil, ErrSensitiveSerialization }
