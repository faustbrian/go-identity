package session

import (
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	identity "github.com/faustbrian/go-identity"
)

// ErrInvalidSSORecoverySession rejects malformed recovery-only state without
// disclosing the recipient, organization, capability or lookup correlators.
var ErrInvalidSSORecoverySession = errors.New("session: invalid SSO recovery session")

// SSORecoverySessionSpec is the complete private storage projection for one
// recovery-only session. IDs and audience are exact 1..128 visible ASCII bytes;
// command and pre-auth identities must additionally have their canonical forms.
// Origin follows the pre-auth exact-origin rules. PolicyVersion is the positive
// current organization enforcement revision and must permit its successor.
// Lookup is a named digest, not a bearer. CSRF must name this exact tenant and
// SessionID at version one. Preserve all four original times across retries;
// ExpiresAt is at most five minutes after IssuedAt and no later than either
// original pre-auth or capability expiry. Never log or expose this projection.
type SSORecoverySessionSpec struct {
	TenantID            identity.TenantID
	OrganizationID      string
	RecipientID         identity.UserID
	SessionID           identity.CommandID
	ConsumeCommandID    identity.CommandID
	PreAuthID           identity.PreAuthTransactionID
	CapabilityID        string
	Origin              string
	Audience            string
	PolicyVersion       uint64
	IssuedAt            time.Time
	ExpiresAt           time.Time
	PreAuthExpiresAt    time.Time
	CapabilityExpiresAt time.Time
	Lookup              TokenDigest
	CSRF                CSRFState
}

// SSORecoverySession owns immutable, storage-neutral recovery-only state. Zero
// is invalid and copies are safe for concurrent reads. It is neither an ordinary
// Session nor a principal, permission, reauthentication grant or capability.
// Construction does not issue credentials, resolve a principal, read live state
// or consume authority. Consumers must independently fence the exact live
// organization policy, recipient, pre-auth, capability and session state, and
// consume the recovery authority atomically with the emergency disable.
type SSORecoverySession struct{ state *ssoRecoverySessionState }

type ssoRecoverySessionState struct{ spec SSORecoverySessionSpec }

// NewSSORecoverySession validates and freezes a complete original projection.
// No clock, IO, token minting, authority consumption or validity renewal occurs.
// The five-minute maximum is the SSO emergency recovery session's fixed bound;
// it cannot extend either original authority's lifetime. Invalid input returns
// only ErrInvalidSSORecoverySession and an invalid zero value.
func NewSSORecoverySession(s SSORecoverySessionSpec) (SSORecoverySession, error) {
	for _, id := range []string{string(s.TenantID), s.OrganizationID, string(s.RecipientID), s.CapabilityID, s.Audience} {
		if !authorityKey(id, 128) {
			return SSORecoverySession{}, ErrInvalidSSORecoverySession
		}
	}
	for _, id := range []identity.CommandID{s.SessionID, s.ConsumeCommandID} {
		if _, err := identity.ParseCommandID(string(id)); err != nil {
			return SSORecoverySession{}, ErrInvalidSSORecoverySession
		}
	}
	if _, err := identity.ParsePreAuthTransactionID(string(s.PreAuthID)); err != nil {
		return SSORecoverySession{}, ErrInvalidSSORecoverySession
	}
	if !preAuthURL(s.Origin, true) || s.PolicyVersion == 0 || s.PolicyVersion == ^uint64(0) {
		return SSORecoverySession{}, ErrInvalidSSORecoverySession
	}
	if s.Lookup.KeyVersion == 0 || s.Lookup.Sum == ([32]byte{}) {
		return SSORecoverySession{}, ErrInvalidSSORecoverySession
	}
	csrf, err := s.CSRF.Bindings()
	expectedCSRF := CSRFBinding{TenantID: s.TenantID, SessionID: string(s.SessionID), SessionVersion: 1}
	if err != nil || csrf.Binding != expectedCSRF {
		return SSORecoverySession{}, ErrInvalidSSORecoverySession
	}
	for _, at := range []time.Time{s.IssuedAt, s.ExpiresAt, s.PreAuthExpiresAt, s.CapabilityExpiresAt} {
		if !validTime(at) || !validTime(at.UTC()) {
			return SSORecoverySession{}, ErrInvalidSSORecoverySession
		}
	}
	ttl := s.ExpiresAt.Sub(s.IssuedAt)
	if ttl <= 0 || ttl > 5*time.Minute || s.ExpiresAt.After(s.PreAuthExpiresAt) || s.ExpiresAt.After(s.CapabilityExpiresAt) {
		return SSORecoverySession{}, ErrInvalidSSORecoverySession
	}

	s.TenantID = identity.TenantID(strings.Clone(string(s.TenantID)))
	s.OrganizationID = strings.Clone(s.OrganizationID)
	s.RecipientID = identity.UserID(strings.Clone(string(s.RecipientID)))
	s.SessionID = identity.CommandID(strings.Clone(string(s.SessionID)))
	s.ConsumeCommandID = identity.CommandID(strings.Clone(string(s.ConsumeCommandID)))
	s.PreAuthID = identity.PreAuthTransactionID(strings.Clone(string(s.PreAuthID)))
	s.CapabilityID = strings.Clone(s.CapabilityID)
	s.Origin = strings.Clone(s.Origin)
	s.Audience = strings.Clone(s.Audience)
	return SSORecoverySession{state: &ssoRecoverySessionState{spec: s}}, nil
}

// Bindings returns a detached private storage projection. Mutation cannot alter
// the retained session. It is not evidence of current state or authority and
// must never be used to reconstruct an ordinary session or extend the timeline.
func (s SSORecoverySession) Bindings() (SSORecoverySessionSpec, error) {
	if s.state == nil {
		return SSORecoverySessionSpec{}, ErrInvalidSSORecoverySession
	}
	return s.state.spec, nil
}

// MatchesEnforcementDisable checks only structural and temporal agreement for
// this exact same-organization, same-policy-revision emergency disable. Time is
// inclusive at original issuance and exclusive at original expiry. Success is
// not generic permission, principal resolution or reauthentication; the consumer
// must independently fence live state and consume recovery authority atomically
// with the disable. Never reuse this predicate for another protected operation.
func (s SSORecoverySession) MatchesEnforcementDisable(now time.Time, tenant identity.TenantID, organizationID string, recipient identity.UserID, policyVersion uint64, origin, audience string) bool {
	if s.state == nil || !validTime(now) {
		return false
	}
	b := s.state.spec
	if now.Before(b.IssuedAt) || !now.Before(b.ExpiresAt) {
		return false
	}
	return tenant == b.TenantID && organizationID == b.OrganizationID && recipient == b.RecipientID && policyVersion == b.PolicyVersion && origin == b.Origin && audience == b.Audience
}

// Format redacts all implicit formatting, including zero values.
func (SSORecoverySession) Format(f fmt.State, _ rune) { io.WriteString(f, "[REDACTED]") }

// MarshalJSON rejects implicit serialization of private recovery state.
func (SSORecoverySession) MarshalJSON() ([]byte, error) { return nil, ErrSecretSerialization }

// MarshalText rejects implicit text and map-key serialization.
func (SSORecoverySession) MarshalText() ([]byte, error) { return nil, ErrSecretSerialization }
