package session

import (
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	identity "github.com/faustbrian/go-identity"
)

// SSORecoveryPreAuthAction is the only consumer of this pre-auth profile.
const SSORecoveryPreAuthAction = "identity.sso.break-glass.consume"

const ssoRecoveryPreAuthTTL = 5 * time.Minute

// SSORecoveryPreAuthScope names exactly one pre-verified capability and its
// organization, recipient and enforcement policy revision. PolicyVersion is
// distinct from the initiation service's authorization policy revision.
// Only the trusted SSO owner may select it; possession of this projection
// proves no credential, active membership, purpose or authority.
type SSORecoveryPreAuthScope struct {
	OrganizationID string
	RecipientID    identity.UserID
	PolicyVersion  uint64
	CapabilityID   string
}

// Validate checks exact bounded IDs and a positive successor-capable version.
// It does not verify a capability or observe the original primary.
func (s SSORecoveryPreAuthScope) Validate() error {
	if !authorityKey(s.OrganizationID, 128) || !authorityKey(string(s.RecipientID), 128) ||
		!authorityKey(s.CapabilityID, 128) || s.PolicyVersion == 0 || s.PolicyVersion == ^uint64(0) {
		return ErrInvalidPreAuthTransaction
	}
	return nil
}

// SSORecoveryPreAuthTransactionSpec is the private, complete storage
// projection. Never use the lesser ordinary transaction projection or accept
// it from client input. It does not substitute for the original cookie.
type SSORecoveryPreAuthTransactionSpec struct {
	Transaction PreAuthTransactionSpec
	Scope       SSORecoveryPreAuthScope
}

// NewSSORecoveryPreAuthTransaction reconstructs an explicit isolated flow.
// It performs no I/O and cannot authenticate or consume a capability.
func NewSSORecoveryPreAuthTransaction(s SSORecoveryPreAuthTransactionSpec) (PreAuthTransaction, error) {
	if s.Transaction.Binding.Intent.Purpose != PreAuthSSORecovery || s.Scope.Validate() != nil {
		return PreAuthTransaction{}, ErrInvalidPreAuthTransaction
	}
	r, err := newPreAuthTransaction(s.Transaction)
	if err != nil {
		return PreAuthTransaction{}, err
	}
	r.state.ssoRecovery = SSORecoveryPreAuthScope{OrganizationID: strings.Clone(s.Scope.OrganizationID),
		RecipientID: identity.UserID(strings.Clone(string(s.Scope.RecipientID))), PolicyVersion: s.Scope.PolicyVersion,
		CapabilityID: strings.Clone(s.Scope.CapabilityID)}
	return r, nil
}

// SSORecoveryBindings projects the exact original scoped recovery flow.
// Ordinary and provider flows do not have this projection.
func (p PreAuthTransaction) SSORecoveryBindings() (SSORecoveryPreAuthTransactionSpec, error) {
	if p.state == nil || p.state.ssoRecovery == (SSORecoveryPreAuthScope{}) {
		return SSORecoveryPreAuthTransactionSpec{}, ErrInvalidPreAuthTransaction
	}
	return SSORecoveryPreAuthTransactionSpec{Transaction: p.state.spec, Scope: p.state.ssoRecovery}, nil
}

// CheckSSORecovery checks the exact original scope, cookie and live time
// window. It does not establish continued primary state or one-use ownership.
func (p PreAuthTransaction) CheckSSORecovery(now time.Time, expected PreAuthBinding, scope SSORecoveryPreAuthScope, cookie TokenDigest) error {
	if p.state == nil || p.state.ssoRecovery == (SSORecoveryPreAuthScope{}) || scope != p.state.ssoRecovery {
		return ErrPreAuthDenied
	}
	return p.state.check(now, expected, cookie)
}

// SSORecoveryPreAuthDigest binds the cookie to the separate recovery purpose
// and exact original flow. This domain omits Remember and binds the three
// length-prefixed scope strings and uint64 enforcement policy version.
func (t Token) SSORecoveryPreAuthDigest(k DigestKey, b PreAuthBinding, scope SSORecoveryPreAuthScope) (TokenDigest, error) {
	if b.Intent.Purpose != PreAuthSSORecovery {
		return TokenDigest{}, ErrInvalidPreAuthTransaction
	}
	return t.preAuthDigest(k, b, PreAuthProviderBinding{}, scope)
}

// NewSSORecoveryPreAuthIssuer selects the fixed HTTPS recovery profile with a
// separate Strict host cookie, exactly five minutes and no callback or cookie
// override. Only use an executor that enforces the same explicit scope.
func NewSSORecoveryPreAuthIssuer(executor PreAuthIssuanceExecutor, c PreAuthIssuerConfig) (*PreAuthIssuer, error) {
	if c.Purpose != PreAuthSSORecovery || c.Action != SSORecoveryPreAuthAction || c.FlowTTL != ssoRecoveryPreAuthTTL ||
		c.CallbackURL != "" || c.Cookie != (CookiePolicy{}) {
		return nil, ErrInvalidIssuer
	}
	c.Cookie = CookiePolicy{name: "__Host-identity_sso_recovery_flow", sameSite: http.SameSiteStrictMode}
	return newPreAuthIssuer(executor, c, FrontchannelCookiePolicy{}, PreAuthProviderBinding{}, PreAuthIssueOperation())
}

// PrepareSSORecovery prepares one original explicitly selected recovery flow.
// The trusted SSO owner must first obtain the bound scope from verification
// of the capability. This method neither verifies nor consumes that proof; it
// binds one exact browser flow without a RememberPolicy or identifier binding.
func (s *PreAuthIssuer) PrepareSSORecovery(input PreAuthPrepareInput, scope SSORecoveryPreAuthScope) (PreparedPreAuthIssuance, error) {
	if s == nil || s.config.Purpose != PreAuthSSORecovery {
		return PreparedPreAuthIssuance{}, ErrInvalidIssuance
	}
	return s.prepare(input, "", nil, scope)
}

func (SSORecoveryPreAuthScope) Format(w fmt.State, _ rune)   { _, _ = io.WriteString(w, "[REDACTED]") }
func (SSORecoveryPreAuthScope) MarshalJSON() ([]byte, error) { return nil, ErrSecretSerialization }
func (SSORecoveryPreAuthScope) MarshalText() ([]byte, error) { return nil, ErrSecretSerialization }
func (SSORecoveryPreAuthTransactionSpec) Format(w fmt.State, _ rune) {
	_, _ = io.WriteString(w, "[REDACTED]")
}
func (SSORecoveryPreAuthTransactionSpec) MarshalJSON() ([]byte, error) {
	return nil, ErrSecretSerialization
}
func (SSORecoveryPreAuthTransactionSpec) MarshalText() ([]byte, error) {
	return nil, ErrSecretSerialization
}
