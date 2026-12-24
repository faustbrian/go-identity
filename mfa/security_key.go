package mfa

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	bearerauth "github.com/faustbrian/go-authentication/v2"
	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
	webauthn "github.com/faustbrian/go-webauthn"
)

// SecurityKeyAssertVerifyRequest borrows an original password-MFA continuation,
// browser cookie and identified WebAuthn assertion. It cannot change the user,
// original remember policy, factor policy or credential version. The native
// owner restores the selected factor from the exact original options command;
// a primary passkey never becomes an enrolled second factor implicitly.
// TenantID, Caller, Origin and Network require trusted transport provenance.
// Keep every borrowed input immutable for the bounded call and never log it.
type SecurityKeyAssertVerifyRequest struct {
	TenantID                          identity.TenantID
	CommandID                         identity.CommandID
	ContinuationID                    ContinuationID
	CeremonyID                        string
	ExpectedVersion                   uint64
	Response                          []byte
	Proof                             capability.Proof
	PreAuthID                         identity.PreAuthTransactionID
	Cookie                            bearerauth.BearerCredential
	Caller                            authorization.DecisionContext
	Origin, Callback, Network, Device string
}

// Validate checks original bounded structure only. It does not authenticate a
// continuation, parse/verify WebAuthn, spend an attempt or issue a session. The
// public WebAuthn owner independently owns response parsing and verification;
// the native MFA owner must atomically consume its verified transition with
// the original capability, continuation and session in the sole coordinator.
func (r SecurityKeyAssertVerifyRequest) Validate() error {
	bad := identity.InvalidInputError{Field: "mfa_security_key_assert_verify"}
	if !validOTPBrowserInput(continuationBrowserInput{
		tenant: r.TenantID, command: r.CommandID, continuation: r.ContinuationID,
		flow: r.PreAuthID, proof: r.Proof, cookie: r.Cookie, caller: r.Caller,
		origin: r.Origin, callback: r.Callback, network: r.Network, device: r.Device,
	}, "identity.mfa.security-key-assert-verify") {
		return bad
	}
	if _, err := identity.ParseCommandID(r.CeremonyID); err != nil ||
		r.CeremonyID == string(r.CommandID) || r.CeremonyID == string(r.ContinuationID) ||
		r.ExpectedVersion != 1 || len(r.Response) == 0 || len(r.Response) > 128<<10 {
		return bad
	}
	return nil
}

// Format prevents browser assertions and continuation/cookie custody escaping.
func (SecurityKeyAssertVerifyRequest) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("mfa.SecurityKeyAssertVerifyRequest(redacted)"))
}

// MarshalJSON denies implicit borrowed-credential export.
func (SecurityKeyAssertVerifyRequest) MarshalJSON() ([]byte, error) {
	return nil, identity.ForbiddenError{}
}

// MarshalText denies implicit text/map-key credential export.
func (SecurityKeyAssertVerifyRequest) MarshalText() ([]byte, error) {
	return nil, identity.ForbiddenError{}
}

// LogValue emits only a constant redaction marker.
func (SecurityKeyAssertVerifyRequest) LogValue() slog.Value {
	return slog.StringValue("mfa.SecurityKeyAssertVerifyRequest(redacted)")
}

// SecurityKeyAssertVerifyResult separates the durable outcome from one-time
// credential delivery. Only a fresh, error-free commit carries the session
// token and CSRF token; replay, unknown outcomes and recovery carry neither.
type SecurityKeyAssertVerifyResult struct {
	Outcome   identity.CommitOutcome
	Session   session.IssueResult
	CSRFToken session.CSRFToken
}

// Format redacts credential delivery and correlated result metadata.
func (SecurityKeyAssertVerifyResult) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("mfa.SecurityKeyAssertVerifyResult(redacted)"))
}

// MarshalJSON rejects implicit export of a reveal-once result.
func (SecurityKeyAssertVerifyResult) MarshalJSON() ([]byte, error) {
	return nil, identity.ForbiddenError{}
}

// MarshalText rejects implicit text or map-key disclosure.
func (SecurityKeyAssertVerifyResult) MarshalText() ([]byte, error) {
	return nil, identity.ForbiddenError{}
}

// LogValue redacts result and credential custody.
func (SecurityKeyAssertVerifyResult) LogValue() slog.Value {
	return slog.StringValue("mfa.SecurityKeyAssertVerifyResult(redacted)")
}

// SecurityKeyCompletionService completes a password-MFA continuation with a
// verified security-key assertion and issues the session. Recovery takes only
// the exact command correlation: it verifies nothing and never redelivers a
// credential. Native composition owns verification, the continuation, the
// browser, the session and ambiguity reconciliation.
type SecurityKeyCompletionService interface {
	AssertVerify(context.Context, SecurityKeyAssertVerifyRequest) (SecurityKeyAssertVerifyResult, error)
	RecoverAssertVerify(context.Context, identity.RecoveryQuery, authorization.DecisionContext) (SecurityKeyAssertVerifyResult, error)
}

// SecurityKeyAssertOptionsRequest borrows an original password-MFA
// continuation and browser cookie to request assertion options for the
// account's confirmed security key. The idempotency key selects the original
// command: a matching retry recovers only that command's metadata and never
// reissues a challenge. The native owner selects the one confirmed key; the
// caller cannot select a factor, credential or user. TenantID, Caller, Origin
// and Network require trusted transport provenance. Keep every borrowed input
// immutable for the bounded call and never log it.
type SecurityKeyAssertOptionsRequest struct {
	TenantID                          identity.TenantID
	IdempotencyKey                    identity.IdempotencyKey
	ContinuationID                    ContinuationID
	Proof                             capability.Proof
	PreAuthID                         identity.PreAuthTransactionID
	Cookie                            bearerauth.BearerCredential
	Caller                            authorization.DecisionContext
	Origin, Callback, Network, Device string
}

// Validate checks original bounded structure only. It does not authenticate
// the continuation, read a factor, create a challenge or spend an attempt.
func (r SecurityKeyAssertOptionsRequest) Validate() error {
	if r.IdempotencyKey == (identity.IdempotencyKey{}) || !validOTPBrowserInput(continuationBrowserInput{
		tenant: r.TenantID, keyed: true, continuation: r.ContinuationID,
		flow: r.PreAuthID, proof: r.Proof, cookie: r.Cookie, caller: r.Caller,
		origin: r.Origin, callback: r.Callback, network: r.Network, device: r.Device,
	}, "identity.mfa.security-key-assert-options") {
		return identity.InvalidInputError{Field: "mfa_security_key_assert_options"}
	}
	return nil
}

// Format prevents continuation and cookie custody escaping.
func (SecurityKeyAssertOptionsRequest) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("mfa.SecurityKeyAssertOptionsRequest(redacted)"))
}

// MarshalJSON denies implicit borrowed-credential export.
func (SecurityKeyAssertOptionsRequest) MarshalJSON() ([]byte, error) {
	return nil, identity.ForbiddenError{}
}

// MarshalText denies implicit text/map-key credential export.
func (SecurityKeyAssertOptionsRequest) MarshalText() ([]byte, error) {
	return nil, identity.ForbiddenError{}
}

// LogValue emits only a constant redaction marker.
func (SecurityKeyAssertOptionsRequest) LogValue() slog.Value {
	return slog.StringValue("mfa.SecurityKeyAssertOptionsRequest(redacted)")
}

// SecurityKeyAssertOptionsResult reports the options command. Options are
// returned only by the invocation that freshly committed it; a replay returns
// metadata. Outcome zero is no authoritative observation, not rollback.
// CeremonyID is the options command, the ceremony the assertion completes.
type SecurityKeyAssertOptionsResult struct {
	CommandID identity.CommandID
	Outcome   identity.CommitOutcome
	Replayed  bool
	ExpiresAt time.Time
	Options   webauthn.AssertionOptions
}

// SecurityKeyAssertionService is the narrow public security-key
// second-factor sign-in port. AssertOptions issues assertion options for the
// continuation's confirmed security key. Native composition owns the original
// continuation, capability and browser custody, the WebAuthn ceremony, risk
// and ambiguity reconciliation. Concurrent calls require immutable inputs and
// bounded contexts.
type SecurityKeyAssertionService interface {
	AssertOptions(context.Context, SecurityKeyAssertOptionsRequest) (SecurityKeyAssertOptionsResult, error)
}
