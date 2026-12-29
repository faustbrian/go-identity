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

// SecurityKeyStepUpOptionsRequest borrows a genuine current session and its
// synchronizer to request assertion options for the account's confirmed
// security key, bound to one purpose and its one record: an organization
// owner action on OrganizationID, or factor management
// (identity.mfa.factor-update) or disable (identity.mfa.disable) on FactorID,
// the factor the proof may change.
// Exactly the record the purpose names is set.
// The idempotency key selects the original command: a matching retry recovers
// only that command's metadata and never issues a second challenge. The
// native owner selects the confirmed key and requires user verification; the
// caller cannot select a factor, credential, user or verification level.
// TenantID, Caller, Origin and Network require trusted transport provenance.
// Keep every borrowed input immutable for the bounded call and never log it.
type SecurityKeyStepUpOptionsRequest struct {
	TenantID       identity.TenantID
	IdempotencyKey identity.IdempotencyKey
	Session        bearerauth.BearerCredential
	CSRFToken      session.CSRFToken
	Purpose        auth.Purpose
	OrganizationID string
	FactorID       FactorID
	Caller         authorization.DecisionContext
	Origin         string
	Network        string
}

// Validate checks original bounded structure only. It authenticates no
// session, reads no factor, creates no challenge and spends no attempt.
func (r SecurityKeyStepUpOptionsRequest) Validate() error {
	if r.IdempotencyKey == (identity.IdempotencyKey{}) || !securityKeyStepUpRecord(r.Purpose, r.OrganizationID, r.FactorID) ||
		!validAuthenticatedFactorInput(r.TenantID, "", r.Caller, r.Origin, r.Network, r.Session, r.CSRFToken, "identity.mfa.security-key-step-up-options", true) {
		return identity.InvalidInputError{Field: "mfa_security_key_step_up_options"}
	}
	return nil
}

// Format prevents session and synchronizer custody escaping.
func (SecurityKeyStepUpOptionsRequest) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("mfa.SecurityKeyStepUpOptionsRequest(redacted)"))
}

// MarshalJSON denies implicit borrowed-credential export.
func (SecurityKeyStepUpOptionsRequest) MarshalJSON() ([]byte, error) {
	return nil, identity.ForbiddenError{}
}

// MarshalText denies implicit text/map-key credential export.
func (SecurityKeyStepUpOptionsRequest) MarshalText() ([]byte, error) {
	return nil, identity.ForbiddenError{}
}

// LogValue emits only a constant redaction marker.
func (SecurityKeyStepUpOptionsRequest) LogValue() slog.Value {
	return slog.StringValue("mfa.SecurityKeyStepUpOptionsRequest(redacted)")
}

// SecurityKeyStepUpOptionsResult reports the options command. Options are
// returned only by the invocation that freshly committed it; a replay returns
// metadata only. Outcome zero is no authoritative observation, not rollback.
// CommandID names the ceremony the assertion completes.
type SecurityKeyStepUpOptionsResult struct {
	CommandID identity.CommandID
	Outcome   identity.CommitOutcome
	Replayed  bool
	ExpiresAt time.Time
	Options   webauthn.AssertionOptions
}

// SecurityKeyStepUpVerifyRequest borrows the same current session and
// synchronizer with the identified WebAuthn assertion for the ceremony that
// OptionsCommandID issued. Purpose and its record (OrganizationID or
// FactorID) must equal the ones the ceremony was bound to. The native owner verifies the assertion, the
// credential's owner, factor generation, user verification and sign counter,
// consumes the ceremony and stores one action-bound proof in a single Work.
type SecurityKeyStepUpVerifyRequest struct {
	TenantID         identity.TenantID
	CommandID        identity.CommandID
	OptionsCommandID identity.CommandID
	Response         []byte
	Session          bearerauth.BearerCredential
	CSRFToken        session.CSRFToken
	Purpose          auth.Purpose
	OrganizationID   string
	FactorID         FactorID
	Caller           authorization.DecisionContext
	Origin           string
	Network          string
}

// Validate checks original bounded structure only. It parses and verifies no
// assertion and authenticates no session.
func (r SecurityKeyStepUpVerifyRequest) Validate() error {
	bad := identity.InvalidInputError{Field: "mfa_security_key_step_up_verify"}
	if !securityKeyStepUpRecord(r.Purpose, r.OrganizationID, r.FactorID) ||
		!validAuthenticatedFactorInput(r.TenantID, r.CommandID, r.Caller, r.Origin, r.Network, r.Session, r.CSRFToken, "identity.mfa.security-key-step-up-verify", false) {
		return bad
	}
	if _, err := identity.ParseCommandID(string(r.OptionsCommandID)); err != nil || r.OptionsCommandID == r.CommandID || len(r.Response) == 0 || len(r.Response) > 128<<10 {
		return bad
	}
	return nil
}

// Format prevents assertion, session and synchronizer custody escaping.
func (SecurityKeyStepUpVerifyRequest) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("mfa.SecurityKeyStepUpVerifyRequest(redacted)"))
}

// MarshalJSON denies implicit borrowed-credential export.
func (SecurityKeyStepUpVerifyRequest) MarshalJSON() ([]byte, error) {
	return nil, identity.ForbiddenError{}
}

// MarshalText denies implicit text/map-key credential export.
func (SecurityKeyStepUpVerifyRequest) MarshalText() ([]byte, error) {
	return nil, identity.ForbiddenError{}
}

// LogValue emits only a constant redaction marker.
func (SecurityKeyStepUpVerifyRequest) LogValue() slog.Value {
	return slog.StringValue("mfa.SecurityKeyStepUpVerifyRequest(redacted)")
}

// SecurityKeyStepUpVerifyResult separates the durable outcome from one-time
// proof delivery. Only a fresh, error-free commit carries the action-bound
// proof; a replay, an unknown outcome or recovery carries none.
type SecurityKeyStepUpVerifyResult struct {
	Outcome     identity.CommitOutcome
	StepUpProof ContinuationProof
}

// Format redacts proof delivery.
func (SecurityKeyStepUpVerifyResult) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("mfa.SecurityKeyStepUpVerifyResult(redacted)"))
}

// MarshalJSON rejects implicit export of a reveal-once result.
func (SecurityKeyStepUpVerifyResult) MarshalJSON() ([]byte, error) {
	return nil, identity.ForbiddenError{}
}

// MarshalText rejects implicit text or map-key disclosure.
func (SecurityKeyStepUpVerifyResult) MarshalText() ([]byte, error) {
	return nil, identity.ForbiddenError{}
}

// LogValue redacts the result and its proof custody.
func (SecurityKeyStepUpVerifyResult) LogValue() slog.Value {
	return slog.StringValue("mfa.SecurityKeyStepUpVerifyResult(redacted)")
}

// SecurityKeyStepUpService is the narrow security-key step-up port for
// organization owner actions and security-key factor management. Recovery takes only the exact command
// correlation: it verifies nothing and never redelivers options or a proof.
// Native composition owns the session, the WebAuthn ceremony, the factor,
// risk and ambiguity reconciliation.
type SecurityKeyStepUpService interface {
	StepUpOptions(context.Context, SecurityKeyStepUpOptionsRequest) (SecurityKeyStepUpOptionsResult, error)
	StepUpVerify(context.Context, SecurityKeyStepUpVerifyRequest) (SecurityKeyStepUpVerifyResult, error)
	RecoverStepUpOptions(context.Context, identity.RecoveryQuery, authorization.DecisionContext) (SecurityKeyStepUpOptionsResult, error)
	RecoverStepUpVerify(context.Context, identity.RecoveryQuery, authorization.DecisionContext) (SecurityKeyStepUpVerifyResult, error)
}

// SecurityKeyFactorUpdatePurpose is the security-key step-up purpose for
// factor management: a fresh proof bound to the one factor it may change.
const SecurityKeyFactorUpdatePurpose auth.Purpose = "identity.mfa.factor-update"

// SecurityKeyDisablePurpose is the security-key step-up purpose for MFA
// disable: a fresh proof bound to the confirmed key being disabled.
const SecurityKeyDisablePurpose auth.Purpose = "identity.mfa.disable"

// securityKeyFactorPurpose reports a purpose that binds one factor rather
// than an organization: factor management and disable.
func securityKeyFactorPurpose(p auth.Purpose) bool {
	return p == SecurityKeyFactorUpdatePurpose || p == SecurityKeyDisablePurpose
}

// securityKeyStepUpOrganizationPurpose is the closed set of organization
// owner actions a security-key step-up may bind: an organization owner's
// fresh credential-specific reauthentication for archive, restore, delete or
// owner transfer.
func securityKeyStepUpOrganizationPurpose(p auth.Purpose) bool {
	switch p {
	case "identity.organization.archive", "identity.organization.restore", "identity.organization.delete", "identity.organization.owner-transfer":
		return true
	default:
		return false
	}
}

// securityKeyStepUpRecord checks the purpose and exactly the record it binds:
// an organization for an owner action, a factor for factor management and
// disable.
func securityKeyStepUpRecord(p auth.Purpose, organization string, factor FactorID) bool {
	if securityKeyFactorPurpose(p) {
		_, err := identity.ParseCommandID(string(factor))
		return organization == "" && err == nil
	}
	return securityKeyStepUpOrganizationPurpose(p) && factor == "" && securityKeyStepUpOrganization(organization)
}

// securityKeyStepUpOrganization bounds the organization a step-up is bound
// to: 1 to 128 visible ASCII bytes. It names, and authorizes, nothing.
func securityKeyStepUpOrganization(id string) bool {
	if len(id) == 0 || len(id) > 128 {
		return false
	}
	for i := range len(id) {
		if id[i] < 0x21 || id[i] > 0x7e {
			return false
		}
	}
	return true
}
