package otp

import (
	"context"
	"fmt"
	"log/slog"
	"net/netip"
	"time"

	auth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	primitive "github.com/faustbrian/go-password/v2"
)

// PasswordResetService is the optional contract for complete email-code password
// reset. Its Send accepts only password-reset/email/sessionless scope and remains
// enumeration-safe. PasswordReset must jointly consume the original OTP, hidden
// canonical emailed-reset capability and browser with password/session effects.
// Recovery observes only original code-free history and cannot create a new
// proof, reset, delivery, session or credential. Implementations must honor ctx
// with bounded deadlines. This package provides no native executor; declaring
// this interface does not enable reset. Existing Send-only services are unchanged.
type PasswordResetService interface {
	Service
	PasswordReset(context.Context, PasswordResetRequest) (PasswordResetResult, error)
	RecoverPasswordReset(context.Context, PasswordResetRecoveryRequest) (PasswordResetResult, error)
}

// PasswordResetSourceService is optional original-source discovery solely for
// trusted transport rate admission. It must authenticate committed selected Send,
// actual original browser and current disclosure policy before exposing the
// original subject/challenge/issuance duration. Never expose it as an HTTP
// discovery endpoint. It grants no current reset authority, and must perform
// no hidden-proof transfer, code comparison/debit, hashing or protected effect.
// Implementations honor bounded ctx and return zero metadata on every error.
type PasswordResetSourceService interface {
	PasswordResetCompletionRateSource(context.Context, identity.TenantID, SendFlow, identity.CommandID, authorization.DecisionContext) (identity.UserID, string, time.Duration, error)
}

// PasswordResetRequest borrows an original sessionless browser, source Send,
// submitted code and unnormalized replacement password. No public reset token,
// target user, attempt ID, authority version, callback, clock or revocation policy
// is accepted. Native composition must allocate original consuming correlation
// and obtain genuine hidden capability custody from the original committed Send.
// Keep NewPassword alive during the call, then destroy it. Never log the input
// or mutate Caller during a call. Copies share borrowed secret custody.
type PasswordResetRequest struct {
	TenantID      identity.TenantID
	Caller        authorization.DecisionContext
	Flow          SendFlow
	SendCommandID identity.CommandID
	Code          auth.OneTimeCode
	NewPassword   primitive.Secret
	Network       string
	Device        string
}

// Validate checks bounded structure, not possession, code correctness, signature,
// current state or mutation permission. Password bytes are never normalized.
func (r PasswordResetRequest) Validate() error {
	if err := validateCheckScope(r.TenantID, "", r.Caller, r.Flow); err != nil {
		return err
	}
	if r.Caller.Request.Action != "identity.otp.password-reset" {
		return ErrInvalidAttempt
	}
	passwordLength := r.NewPassword.Len()
	if !boundedText(r.Device, 128, false) || passwordLength == 0 || passwordLength > 1<<20 {
		return ErrInvalidAttempt
	}
	if _, err := identity.ParseCommandID(string(r.SendCommandID)); err != nil {
		return ErrInvalidAttempt
	}
	kind, _, _, err := r.Flow.Bindings()
	if err != nil || kind != FlowAuthorizationPreAuthTransaction {
		return ErrInvalidAttempt
	}
	if _, err := r.Code.CommandDigest([32]byte{1}, "identity.otp.password-reset.validation"); err != nil {
		return ErrInvalidAttempt
	}
	address, err := netip.ParseAddr(r.Network)
	if err != nil || address.Zone() != "" || address.String() != r.Network {
		return ErrInvalidAttempt
	}
	return nil
}

// PasswordResetRecovery retains original server-issued attempt correlation.
// It contains no code, password, capability or cookie and grants no permission.
// Copies are immutable; HTTP may project these fields only for reconciliation.
type PasswordResetRecovery struct{ bindings CheckRecoveryBindings }

// NewPasswordResetRecovery validates only bounded correlation. The Send and
// consuming command must differ; no identity or fingerprint may be minted by
// an untrusted caller as a replacement attempt. The native owner authenticates
// every field against its original consuming journal and current disclosure policy.
func NewPasswordResetRecovery(b CheckRecoveryBindings) (PasswordResetRecovery, error) {
	if b.SendCommandID == b.Attempt.CommandID {
		return PasswordResetRecovery{}, ErrInvalidAttempt
	}
	if _, err := NewCheckRecovery(b); err != nil {
		return PasswordResetRecovery{}, err
	}
	return PasswordResetRecovery{bindings: b}, nil
}

// Bindings returns a code-free structural copy, never proof or new authority.
func (r PasswordResetRecovery) Bindings() (CheckRecoveryBindings, error) {
	if _, err := NewPasswordResetRecovery(r.bindings); err != nil {
		return CheckRecoveryBindings{}, err
	}
	return r.bindings, nil
}

// PasswordResetRecoveryRequest supplies current caller and original browser
// possession without resubmitting any code/password or creating an attempt.
// Successful history remains recoverable after its flow is consumed; possession
// and current disclosure policy, not executable flow state, authorize metadata.
type PasswordResetRecoveryRequest struct {
	TenantID identity.TenantID
	Caller   authorization.DecisionContext
	Flow     SendFlow
	Recovery PasswordResetRecovery
}

// PasswordResetResult exposes credential successors and complete required
// session invalidation only after known commitment. It never issues a session
// or replacement bearer. Recovery is retained on ambiguous or counted-denied
// outcomes; it cannot recompare/debit a code or repeat password preparation.
type PasswordResetResult struct {
	CommandID                  identity.CommandID
	Outcome                    identity.CommitOutcome
	CredentialID               identity.CredentialID
	CredentialVersion          uint64
	CredentialAuthorityVersion uint64
	SessionsRevoked            bool
	Recovery                   PasswordResetRecovery
	RetryAfter                 time.Duration
}

func (PasswordResetRequest) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("otp.PasswordResetRequest(redacted)"))
}
func (PasswordResetRequest) MarshalJSON() ([]byte, error) { return nil, ErrSensitiveSerialization }
func (PasswordResetRequest) MarshalText() ([]byte, error) { return nil, ErrSensitiveSerialization }
func (PasswordResetRequest) LogValue() slog.Value {
	return slog.StringValue("otp.PasswordResetRequest(redacted)")
}
func (PasswordResetRecovery) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("otp.PasswordResetRecovery(redacted)"))
}
func (PasswordResetRecovery) MarshalJSON() ([]byte, error) { return nil, ErrSensitiveSerialization }
func (PasswordResetRecovery) MarshalText() ([]byte, error) { return nil, ErrSensitiveSerialization }
func (PasswordResetRecovery) LogValue() slog.Value {
	return slog.StringValue("otp.PasswordResetRecovery(redacted)")
}
func (PasswordResetRecoveryRequest) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("otp.PasswordResetRecoveryRequest(redacted)"))
}
func (PasswordResetRecoveryRequest) MarshalJSON() ([]byte, error) {
	return nil, ErrSensitiveSerialization
}
func (PasswordResetRecoveryRequest) MarshalText() ([]byte, error) {
	return nil, ErrSensitiveSerialization
}
func (PasswordResetRecoveryRequest) LogValue() slog.Value {
	return slog.StringValue("otp.PasswordResetRecoveryRequest(redacted)")
}
func (PasswordResetResult) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("otp.PasswordResetResult(redacted)"))
}
func (PasswordResetResult) MarshalJSON() ([]byte, error) { return nil, ErrSensitiveSerialization }
func (PasswordResetResult) MarshalText() ([]byte, error) { return nil, ErrSensitiveSerialization }
func (PasswordResetResult) LogValue() slog.Value {
	return slog.StringValue("otp.PasswordResetResult(redacted)")
}
