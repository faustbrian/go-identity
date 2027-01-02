package mfa

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/url"
	"reflect"
	"strings"
	"time"

	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
)

// AdminMFARecoveryCapabilityPurpose is a separate internal account-recovery
// capability purpose, not administrative issuance authority, a sign-in method,
// an MFA continuation or a selected public endpoint.
const AdminMFARecoveryCapabilityPurpose capability.Purpose = "identity.mfa.admin-account-recovery"

// This explicit first profile retains the incumbent MFA continuation's short
// five-minute ceiling (continuation.go), rather than the password-reset
// profile's one-hour maximum. Expiry is exclusive and is never renewed here.
const adminMFARecoveryCapabilityMaximumLifetime = 5 * time.Minute

// AdminMFARecoveryCapabilityProfileConfig is trusted deployment scope, never
// token-selected. Issuer is exact HTTPS without userinfo/query/fragment, at most
// 256 visible ASCII bytes; Audience is exact nonempty visible ASCII, at most
// 256 bytes. Construction copies both. No signing key or provider is retained.
type AdminMFARecoveryCapabilityProfileConfig struct{ Issuer, Audience string }

// AdminMFARecoveryCapabilitySpec is trusted original native issuance scope,
// not proof that reset committed or that a channel remains verified. Native
// transaction owners must establish those facts and the current user epochs.
// CapabilityID is the issuer-selected canonical nonzero 128-bit root identity
// carried as Payload.ID by pinned capability/v2. It must be empty before
// preparation and exact once the issuer has prepared the original grant.
// IssueCommandID names the separate original issue command, not the reset.
// Times are positive UTC whole seconds, with a lifetime of at most five minutes.
// No administrator, approver, reason, address, recipient or secret is accepted.
type AdminMFARecoveryCapabilitySpec struct {
	TenantID                    identity.TenantID
	UserID                      identity.UserID
	CapabilityID                string
	IssueCommandID              identity.CommandID
	ResetCommandID              identity.CommandID
	ResetFactorAuthorityVersion uint64
	ResetCascadeID              identity.CascadeID
	ResetCascadeGeneration      uint64
	IdentifierKind              identity.IdentifierKind
	IdentifierID                identity.IdentifierID
	IdentifierVersion           uint64
	VerificationVersion         uint64
	UserAuthorityVersion        uint64
	IdentifierAuthorityVersion  uint64
	CredentialAuthorityVersion  uint64
	IssuedAt                    time.Time
	ExpiresAt                   time.Time
}

// AdminMFARecoveryCapabilityProfile is immutable pure payload/scope policy.
// Zero denies. It signs or verifies no token, performs no IO, samples no clock,
// selects no recipient, and grants no authenticated session. MaxUses=1 declares
// a required bound only: the existing native capability issuer/consumption
// transaction remains the authority for one-time use, committed-reset admission,
// predecessor invalidation and durable delivery. No such operation is added.
type AdminMFARecoveryCapabilityProfile struct {
	state *adminMFARecoveryCapabilityProfileState
}
type adminMFARecoveryCapabilityProfileState struct{ issuer, audience string }

// NewAdminMFARecoveryCapabilityProfile freezes exact trusted deployment scope.
func NewAdminMFARecoveryCapabilityProfile(config AdminMFARecoveryCapabilityProfileConfig) (AdminMFARecoveryCapabilityProfile, error) {
	if !adminMFARecoveryCapabilityText(config.Issuer, 256) || !adminMFARecoveryCapabilityText(config.Audience, 256) || strings.ContainsRune(config.Issuer, '#') {
		return AdminMFARecoveryCapabilityProfile{}, invalidAdminMFARecoveryCapability()
	}
	u, err := url.Parse(config.Issuer)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.Opaque != "" {
		return AdminMFARecoveryCapabilityProfile{}, invalidAdminMFARecoveryCapability()
	}
	return AdminMFARecoveryCapabilityProfile{state: &adminMFARecoveryCapabilityProfileState{issuer: strings.Clone(config.Issuer), audience: strings.Clone(config.Audience)}}, nil
}

// Payload binds only original safe correlation/authority references, never the
// full administrative intent digest (which includes a sensitive reason). The
// private scope digest contains no actor, reason or raw recovery address. It is
// correlation, not an independently approved proof or an assertion of commit.
// The issuer must retain the exact ID and times and never return bearer material
// to an administrator. Every returned collection belongs to the caller.
func (p AdminMFARecoveryCapabilityProfile) Payload(s AdminMFARecoveryCapabilitySpec) (capability.Payload, error) {
	if _, err := identity.ParseCommandID(s.CapabilityID); err != nil {
		return capability.Payload{}, invalidAdminMFARecoveryCapability()
	}
	return p.payload(s)
}

// PreparePayload supplies immutable scope to the existing native issuer,
// which allocates and signs Payload.ID. It does not allocate or issue a grant.
// The signed ID is checked against the exact retained original at authorization.
func (p AdminMFARecoveryCapabilityProfile) PreparePayload(s AdminMFARecoveryCapabilitySpec) (capability.Payload, error) {
	if s.CapabilityID != "" {
		return capability.Payload{}, invalidAdminMFARecoveryCapability()
	}
	return p.payload(s)
}

func (p AdminMFARecoveryCapabilityProfile) payload(s AdminMFARecoveryCapabilitySpec) (capability.Payload, error) {
	if p.state == nil || !validAdminMFARecoveryCapabilitySpec(s) {
		return capability.Payload{}, invalidAdminMFARecoveryCapability()
	}
	wire, err := json.Marshal(struct {
		Domain                      string
		Tenant                      string
		TargetUser                  string
		IssueCommand                string
		ResetCommand                string
		ResetFactorAuthorityVersion uint64
		ResetCascade                string
		ResetCascadeGeneration      uint64
		IdentifierKind              string
		Identifier                  string
		IdentifierVersion           uint64
		VerificationVersion         uint64
		UserAuthorityVersion        uint64
		IdentifierAuthorityVersion  uint64
		CredentialAuthorityVersion  uint64
	}{
		Domain:                      "identity-admin-mfa-account-recovery-scope-v1",
		Tenant:                      string(s.TenantID),
		TargetUser:                  string(s.UserID),
		IssueCommand:                string(s.IssueCommandID),
		ResetCommand:                string(s.ResetCommandID),
		ResetFactorAuthorityVersion: s.ResetFactorAuthorityVersion,
		ResetCascade:                string(s.ResetCascadeID),
		ResetCascadeGeneration:      s.ResetCascadeGeneration,
		IdentifierKind:              string(s.IdentifierKind),
		Identifier:                  string(s.IdentifierID),
		IdentifierVersion:           s.IdentifierVersion,
		VerificationVersion:         s.VerificationVersion,
		UserAuthorityVersion:        s.UserAuthorityVersion,
		IdentifierAuthorityVersion:  s.IdentifierAuthorityVersion,
		CredentialAuthorityVersion:  s.CredentialAuthorityVersion,
	})
	if err != nil {
		return capability.Payload{}, invalidAdminMFARecoveryCapability()
	}
	defer clear(wire)
	digest := sha256.Sum256(wire)
	payload := capability.Payload{
		Version:       1,
		Issuer:        p.state.issuer,
		Audiences:     []string{p.state.audience},
		Subject:       string(s.UserID),
		Resource:      "identity.mfa.admin-recovery/" + string(s.IssueCommandID),
		Operation:     string(AdminMFARecoveryCapabilityPurpose),
		IssuedAt:      s.IssuedAt,
		NotBefore:     s.IssuedAt,
		ExpiresAt:     s.ExpiresAt,
		ID:            s.CapabilityID,
		Tenant:        string(s.TenantID),
		CorrelationID: string(s.IssueCommandID),
		MaxUses:       1,
		Caveats: map[string]string{
			"mfa.profile":                  "identity-admin-mfa-account-recovery-v1",
			"mfa.scope":                    hex.EncodeToString(digest[:]),
			"authentication.recovery_path": "administrator",
		},
	}
	if payload.ID != "" {
		encoded, err := capability.CanonicalPayload(payload, capability.DefaultLimits())
		clear(encoded)
		if err != nil {
			return capability.Payload{}, invalidAdminMFARecoveryCapability()
		}
	}
	return payload, nil
}

// Authorize checks an already genuinely verified grant against independently
// loaded original scope and explicit trusted current time. Every field must
// match, including ID, purpose, exact audience, original timestamps and all
// reference/epoch bindings. Extra caveats/audiences, zero grants and expiry deny.
// This does not reverify signature/revocation, consume a use, establish current
// rows, invalidate a predecessor, issue a credential or authorize normal sign-in.
func (p AdminMFARecoveryCapabilityProfile) Authorize(grant capability.Grant, original AdminMFARecoveryCapabilitySpec, now time.Time) error {
	if now.IsZero() || now.Before(original.IssuedAt) || !now.Before(original.ExpiresAt) || grant.EnvelopeDigest() == ([32]byte{}) {
		return identity.ForbiddenError{}
	}
	expected, err := p.Payload(original)
	if err != nil || !reflect.DeepEqual(expected, grant.Payload()) {
		return identity.ForbiddenError{}
	}
	return nil
}

func validAdminMFARecoveryCapabilitySpec(s AdminMFARecoveryCapabilitySpec) bool {
	for _, id := range []string{string(s.TenantID), string(s.UserID), string(s.IdentifierID)} {
		if _, err := identity.ParseIdentifierID(id); err != nil {
			return false
		}
	}
	for _, id := range []identity.CommandID{s.IssueCommandID, s.ResetCommandID} {
		if _, err := identity.ParseCommandID(string(id)); err != nil {
			return false
		}
	}
	if _, err := identity.ParseCascadeID(string(s.ResetCascadeID)); err != nil {
		return false
	}
	if s.IssueCommandID == s.ResetCommandID || s.ResetFactorAuthorityVersion < 2 || s.ResetCascadeGeneration == 0 {
		return false
	}
	if s.IdentifierKind != identity.IdentifierEmail && s.IdentifierKind != identity.IdentifierPhone {
		return false
	}
	if s.IdentifierVersion == 0 || s.VerificationVersion == 0 || s.UserAuthorityVersion == 0 || s.IdentifierAuthorityVersion == 0 || s.CredentialAuthorityVersion == 0 {
		return false
	}
	return adminMFARecoveryCapabilitySecond(s.IssuedAt) && adminMFARecoveryCapabilitySecond(s.ExpiresAt) && s.ExpiresAt.After(s.IssuedAt) && s.ExpiresAt.Sub(s.IssuedAt) <= adminMFARecoveryCapabilityMaximumLifetime
}

func adminMFARecoveryCapabilitySecond(t time.Time) bool {
	return t.Location() == time.UTC && t.Unix() > 0 && t.Nanosecond() == 0 && t.UTC().Year() >= 1 && t.UTC().Year() <= 9999
}

func adminMFARecoveryCapabilityText(s string, maximum int) bool {
	if len(s) == 0 || len(s) > maximum {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 33 || s[i] > 126 {
			return false
		}
	}
	return true
}

func invalidAdminMFARecoveryCapability() error {
	return identity.InvalidInputError{Field: "admin_mfa_recovery_capability"}
}

func (AdminMFARecoveryCapabilityProfileConfig) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("mfa.AdminMFARecoveryCapabilityProfileConfig(redacted)"))
}
func (AdminMFARecoveryCapabilityProfileConfig) MarshalJSON() ([]byte, error) {
	return nil, identity.ForbiddenError{}
}
func (AdminMFARecoveryCapabilityProfileConfig) MarshalText() ([]byte, error) {
	return nil, identity.ForbiddenError{}
}
func (AdminMFARecoveryCapabilityProfileConfig) LogValue() slog.Value {
	return slog.StringValue("mfa.AdminMFARecoveryCapabilityProfileConfig(redacted)")
}
func (AdminMFARecoveryCapabilitySpec) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("mfa.AdminMFARecoveryCapabilitySpec(redacted)"))
}
func (AdminMFARecoveryCapabilitySpec) MarshalJSON() ([]byte, error) {
	return nil, identity.ForbiddenError{}
}
func (AdminMFARecoveryCapabilitySpec) MarshalText() ([]byte, error) {
	return nil, identity.ForbiddenError{}
}
func (AdminMFARecoveryCapabilitySpec) LogValue() slog.Value {
	return slog.StringValue("mfa.AdminMFARecoveryCapabilitySpec(redacted)")
}
func (AdminMFARecoveryCapabilityProfile) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("mfa.AdminMFARecoveryCapabilityProfile(redacted)"))
}
func (AdminMFARecoveryCapabilityProfile) MarshalJSON() ([]byte, error) {
	return nil, identity.ForbiddenError{}
}
func (AdminMFARecoveryCapabilityProfile) MarshalText() ([]byte, error) {
	return nil, identity.ForbiddenError{}
}
func (AdminMFARecoveryCapabilityProfile) LogValue() slog.Value {
	return slog.StringValue("mfa.AdminMFARecoveryCapabilityProfile(redacted)")
}
