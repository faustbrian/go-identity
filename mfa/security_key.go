package mfa

import (
	"fmt"
	"log/slog"

	bearerauth "github.com/faustbrian/go-authentication/v2"
	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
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
