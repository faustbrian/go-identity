package password

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
)

const requiredPasswordChangeProfile = "identity-password-required-change-v1"

// RequiredPasswordChangeOriginDigest commits the exact canonical HTTPS origin,
// not a callback URL. It grants no transport provenance or browser possession;
// native composition must use its allowed original pre-auth origin, not choose
// a replacement supplied by the bearer. This is non-secret signed metadata.
func RequiredPasswordChangeOriginDigest(origin string) ([32]byte, error) {
	u, err := url.Parse(origin)
	if err != nil || len(origin) > 2048 || u.Scheme != "https" || u.Host == "" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.RawFragment != "" || u.Opaque != "" || u.String() != origin {
		return [32]byte{}, ErrPasswordWork
	}
	return sha256.Sum256([]byte(requiredPasswordChangeProfile + "/origin\x00" + origin)), nil
}

// RequiredPasswordChangeSpec freezes one original password comparison's scope.
// Generation names the administrator-created password successor, not a session
// version. These passive fields prove neither comparison nor browser possession.
// OriginDigest is the existing pre-auth binding's exact origin commitment; no
// browser cookie, password, verifier or bearer belongs in this signed metadata.
// Completion creates no session and cannot substitute for normal MFA signin.
type RequiredPasswordChangeSpec struct {
	ID, PrimaryCommandID                                                         identity.CommandID
	Credential                                                                   identity.CredentialRef
	Generation, UserVersion                                                      uint64
	UserAuthorityVersion, CredentialAuthorityVersion, IdentifierAuthorityVersion uint64
	GlobalVersion, TenantVersion, AuthorizationVersion                           uint64
	IdentifierID                                                                 identity.IdentifierID
	IdentifierVersion, VerificationVersion                                       uint64
	SourcePreAuthID                                                              identity.PreAuthTransactionID
	OriginDigest                                                                 [32]byte
	PolicyID                                                                     string
	PolicyVersion                                                                uint64
	IssuedAt, ExpiresAt                                                          time.Time
}

// RequiredPasswordChangeScope is immutable scope for the existing one-use
// capability owner. It adds no continuation store, session or replay workflow.
type RequiredPasswordChangeScope struct{ spec RequiredPasswordChangeSpec }

func (RequiredPasswordChangeScope) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("password.RequiredPasswordChangeScope(redacted)"))
}
func (RequiredPasswordChangeScope) MarshalJSON() ([]byte, error) { return nil, ErrPasswordWork }
func (RequiredPasswordChangeScope) MarshalText() ([]byte, error) { return nil, ErrPasswordWork }

// NewRequiredPasswordChangeScope validates immutable structure only. Native
// composition must establish actual primary comparison, original flow possession,
// current authority and primary-commit provenance before staging the child.
func NewRequiredPasswordChangeScope(s RequiredPasswordChangeSpec) (RequiredPasswordChangeScope, error) {
	_, idErr := identity.ParseCommandID(string(s.ID))
	_, primaryErr := identity.ParseCommandID(string(s.PrimaryCommandID))
	_, flowErr := identity.ParsePreAuthTransactionID(string(s.SourcePreAuthID))
	_, identifierErr := identity.ParseIdentifierID(string(s.IdentifierID))
	if idErr != nil || primaryErr != nil || flowErr != nil || identifierErr != nil || s.ID == s.PrimaryCommandID || s.Credential.Validate(s.Credential.TenantID, s.Credential.UserID) != nil || s.Credential.Kind != identity.CredentialPassword || s.Credential.Owner != "identity/password" || s.Generation == 0 || s.Generation > s.Credential.Version || s.OriginDigest == ([32]byte{}) || !boundedChangeText(s.PolicyID) {
		return RequiredPasswordChangeScope{}, ErrPasswordWork
	}
	for _, version := range []uint64{s.UserVersion, s.UserAuthorityVersion, s.CredentialAuthorityVersion, s.IdentifierAuthorityVersion, s.GlobalVersion, s.TenantVersion, s.AuthorizationVersion, s.IdentifierVersion, s.VerificationVersion, s.PolicyVersion} {
		if version == 0 {
			return RequiredPasswordChangeScope{}, ErrPasswordWork
		}
	}
	for _, at := range []time.Time{s.IssuedAt, s.ExpiresAt} {
		if at.Location() != time.UTC || at.Nanosecond() != 0 || at.Unix() <= 0 || at.UTC().Year() > 9999 {
			return RequiredPasswordChangeScope{}, ErrPasswordWork
		}
	}
	if !s.ExpiresAt.After(s.IssuedAt) || s.ExpiresAt.Sub(s.IssuedAt) > 5*time.Minute {
		return RequiredPasswordChangeScope{}, ErrPasswordWork
	}
	return RequiredPasswordChangeScope{spec: s}, nil
}

// Bindings returns a copy, not authority to replace any current observation.
func (s RequiredPasswordChangeScope) Bindings() (RequiredPasswordChangeSpec, error) {
	if _, err := NewRequiredPasswordChangeScope(s.spec); err != nil {
		return RequiredPasswordChangeSpec{}, err
	}
	return s.spec, nil
}

// ScopeDigest commits every immutable field, including original expiry. It is
// non-secret correlation, not an authenticated proof or renewable clearance.
func (s RequiredPasswordChangeScope) ScopeDigest() ([32]byte, error) {
	if _, err := s.Bindings(); err != nil {
		return [32]byte{}, err
	}
	wire, err := json.Marshal(s.spec)
	if err != nil {
		return [32]byte{}, ErrPasswordWork
	}
	return sha256.Sum256(append([]byte(requiredPasswordChangeProfile+"\x00"), wire...)), nil
}

// CapabilityPayload uses the existing signed one-use format. The 14 closed
// caveats fit its unchanged default limits; origin is committed rather than
// imposing a shorter URL limit than the original browser flow. This signs and
// consumes nothing and does not issue unrestricted authentication authority.
func (s RequiredPasswordChangeScope) CapabilityPayload(issuer, audience string) (capability.Payload, error) {
	digest, err := s.ScopeDigest()
	if err != nil {
		return capability.Payload{}, err
	}
	b := s.spec
	number := func(v uint64) string { return strconv.FormatUint(v, 10) }
	authority := strings.Join([]string{number(b.GlobalVersion), number(b.TenantVersion), number(b.UserAuthorityVersion), number(b.CredentialAuthorityVersion), number(b.IdentifierAuthorityVersion), number(b.AuthorizationVersion)}, ":")
	p := capability.Payload{
		Version: 1, Issuer: issuer, Audiences: []string{audience},
		Subject: string(b.Credential.UserID), Tenant: string(b.Credential.TenantID),
		ID: string(b.ID), CorrelationID: string(b.PrimaryCommandID),
		Resource: "password/required-changes/" + string(b.ID), Operation: "identity.password.change",
		IssuedAt: b.IssuedAt, NotBefore: b.IssuedAt, ExpiresAt: b.ExpiresAt, MaxUses: 1,
		Caveats: map[string]string{
			"password.profile":              requiredPasswordChangeProfile,
			"password.scope":                hex.EncodeToString(digest[:]),
			"password.credential":           string(b.Credential.ID),
			"password.version":              number(b.Credential.Version),
			"password.generation":           number(b.Generation),
			"password.user-version":         number(b.UserVersion),
			"password.authority":            authority,
			"password.identifier":           string(b.IdentifierID),
			"password.identifier-version":   number(b.IdentifierVersion),
			"password.verification-version": number(b.VerificationVersion),
			"password.preauth":              string(b.SourcePreAuthID),
			"password.origin":               hex.EncodeToString(b.OriginDigest[:]),
			"password.policy":               b.PolicyID,
			"password.policy-version":       number(b.PolicyVersion),
		},
	}
	if _, err := capability.CanonicalPayload(p, capability.DefaultLimits()); err != nil {
		return capability.Payload{}, ErrPasswordWork
	}
	return p, nil
}

// RequiredPasswordChangeScopeFromPayload interprets only this closed signed
// profile. The caller must obtain payload from the real issuer's verified Grant
// and original durable issuance; parsing alone grants no permission or freshness.
func RequiredPasswordChangeScopeFromPayload(p capability.Payload, issuer, audience string) (RequiredPasswordChangeScope, error) {
	if len(p.Caveats) != 14 || p.Caveats["password.profile"] != requiredPasswordChangeProfile {
		return RequiredPasswordChangeScope{}, ErrPasswordWork
	}
	var parseErr bool
	number := func(key string) uint64 {
		raw := p.Caveats[key]
		v, err := strconv.ParseUint(raw, 10, 64)
		if err != nil || v == 0 || strconv.FormatUint(v, 10) != raw {
			parseErr = true
		}
		return v
	}
	var origin [32]byte
	decoded, err := hex.DecodeString(p.Caveats["password.origin"])
	if err != nil || len(decoded) != 32 || hex.EncodeToString(decoded) != p.Caveats["password.origin"] {
		return RequiredPasswordChangeScope{}, ErrPasswordWork
	}
	copy(origin[:], decoded)
	parts := strings.Split(p.Caveats["password.authority"], ":")
	if len(parts) != 6 {
		return RequiredPasswordChangeScope{}, ErrPasswordWork
	}
	var authority [6]uint64
	for i, raw := range parts {
		value, err := strconv.ParseUint(raw, 10, 64)
		if err != nil || value == 0 || strconv.FormatUint(value, 10) != raw {
			return RequiredPasswordChangeScope{}, ErrPasswordWork
		}
		authority[i] = value
	}
	spec := RequiredPasswordChangeSpec{
		ID: identity.CommandID(p.ID), PrimaryCommandID: identity.CommandID(p.CorrelationID),
		Credential: identity.CredentialRef{ID: identity.CredentialID(p.Caveats["password.credential"]), TenantID: identity.TenantID(p.Tenant), UserID: identity.UserID(p.Subject), Kind: identity.CredentialPassword, Owner: "identity/password", Version: number("password.version")},
		Generation: number("password.generation"), UserVersion: number("password.user-version"),
		GlobalVersion: authority[0], TenantVersion: authority[1], UserAuthorityVersion: authority[2],
		CredentialAuthorityVersion: authority[3], IdentifierAuthorityVersion: authority[4], AuthorizationVersion: authority[5],
		IdentifierID:      identity.IdentifierID(p.Caveats["password.identifier"]),
		IdentifierVersion: number("password.identifier-version"), VerificationVersion: number("password.verification-version"),
		SourcePreAuthID: identity.PreAuthTransactionID(p.Caveats["password.preauth"]), OriginDigest: origin,
		PolicyID: p.Caveats["password.policy"], PolicyVersion: number("password.policy-version"),
		IssuedAt: p.IssuedAt, ExpiresAt: p.ExpiresAt,
	}
	if parseErr {
		return RequiredPasswordChangeScope{}, ErrPasswordWork
	}
	scope, err := NewRequiredPasswordChangeScope(spec)
	if err != nil {
		return RequiredPasswordChangeScope{}, err
	}
	expected, err := scope.CapabilityPayload(issuer, audience)
	if err != nil {
		return RequiredPasswordChangeScope{}, err
	}
	actualWire, actualErr := capability.CanonicalPayload(p, capability.DefaultLimits())
	expectedWire, expectedErr := capability.CanonicalPayload(expected, capability.DefaultLimits())
	if actualErr != nil || expectedErr != nil || !bytes.Equal(actualWire, expectedWire) {
		return RequiredPasswordChangeScope{}, ErrPasswordWork
	}
	return scope, nil
}
