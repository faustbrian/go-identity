package mfa

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	bearerauth "github.com/faustbrian/go-authentication/v2"
	auth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
	webauthn "github.com/faustbrian/go-webauthn"
)

// SecurityKeyOptionsRequest is one browser request for security-key
// registration options. The idempotency key selects the original command:
// a matching retry recovers only that command's metadata and never reissues
// a challenge. Session, Proof and CSRFToken are the original password
// owner's custody; none of them is a permission by itself. TenantID, Caller,
// Origin and Network require trusted transport provenance.
type SecurityKeyOptionsRequest struct {
	TenantID       identity.TenantID
	IdempotencyKey identity.IdempotencyKey
	Session        bearerauth.BearerCredential
	Proof          auth.ReauthenticationProof
	CSRFToken      session.CSRFToken
	Caller         authorization.DecisionContext
	Origin         string
	Network        string
}

// SecurityKeyVerifyRequest is the browser's registration response for an
// issued options ceremony. CeremonyID is the options command. CommandID is
// the client's own verify command: a retry with the same CommandID and
// request recovers that command, and a changed request under it conflicts.
// Session and CSRFToken must still be the options command's current session
// and synchronizer.
type SecurityKeyVerifyRequest struct {
	TenantID   identity.TenantID
	CommandID  identity.CommandID
	CeremonyID string
	Response   []byte
	Session    bearerauth.BearerCredential
	CSRFToken  session.CSRFToken
	Caller     authorization.DecisionContext
	Origin     string
	Network    string
}

// SecurityKeyOptionsResult reports the options command. Options are returned
// only by the invocation that freshly committed it; a replay returns metadata.
// Outcome zero is no authoritative observation, not rollback.
type SecurityKeyOptionsResult struct {
	CommandID identity.CommandID
	Outcome   identity.CommitOutcome
	Replayed  bool
	FactorID  string
	ExpiresAt time.Time
	Options   webauthn.RegistrationOptions
}

// SecurityKeyVerifyResult reports the verify command. Activated is true only
// for the invocation that freshly committed the confirmation.
type SecurityKeyVerifyResult struct {
	CommandID identity.CommandID
	Outcome   identity.CommitOutcome
	Replayed  bool
	FactorID  string
	Activated bool
}

// SecurityKeyEnrollmentService is the narrow public security-key
// second-factor enrollment port. BeginEnrollment creates a pending security
// key and its registration options; VerifyEnrollment confirms it as the
// account's first active factor. An account holds at most one security key.
// Native composition owns keyed preparation, risk, the original session and
// proof custody, the WebAuthn ceremony and ambiguity reconciliation.
// Concurrent calls require immutable inputs and bounded contexts.
type SecurityKeyEnrollmentService interface {
	BeginEnrollment(context.Context, SecurityKeyOptionsRequest) (SecurityKeyOptionsResult, error)
	VerifyEnrollment(context.Context, SecurityKeyVerifyRequest) (SecurityKeyVerifyResult, error)
}

// Format prevents session, proof and CSRF custody escaping.
func (SecurityKeyOptionsRequest) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("mfa.SecurityKeyOptionsRequest(redacted)"))
}

// MarshalJSON denies implicit borrowed-credential export.
func (SecurityKeyOptionsRequest) MarshalJSON() ([]byte, error) {
	return nil, identity.ForbiddenError{}
}

// MarshalText denies implicit text/map-key credential export.
func (SecurityKeyOptionsRequest) MarshalText() ([]byte, error) {
	return nil, identity.ForbiddenError{}
}

// LogValue emits only a constant redaction marker.
func (SecurityKeyOptionsRequest) LogValue() slog.Value {
	return slog.StringValue("mfa.SecurityKeyOptionsRequest(redacted)")
}

// Format prevents session, CSRF and browser response custody escaping.
func (SecurityKeyVerifyRequest) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("mfa.SecurityKeyVerifyRequest(redacted)"))
}

// MarshalJSON denies implicit borrowed-credential export.
func (SecurityKeyVerifyRequest) MarshalJSON() ([]byte, error) {
	return nil, identity.ForbiddenError{}
}

// MarshalText denies implicit text/map-key credential export.
func (SecurityKeyVerifyRequest) MarshalText() ([]byte, error) {
	return nil, identity.ForbiddenError{}
}

// LogValue emits only a constant redaction marker.
func (SecurityKeyVerifyRequest) LogValue() slog.Value {
	return slog.StringValue("mfa.SecurityKeyVerifyRequest(redacted)")
}
