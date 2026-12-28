// Package apikey owns API-key secret custody, immutable grants and
// current-authority reduction. Durable workflows are supplied by owned adapters,
// not application-written stores. Profiles explicitly select user/organization
// ownership and unlimited/modern token-bucket quotas without cache fallback.
package apikey

import (
	"errors"
	"fmt"
	"io"
	"strings"
	"time"
	"unicode/utf8"

	identity "github.com/faustbrian/go-identity"
)

var (
	ErrInvalid         = errors.New("apikey: invalid input")
	ErrDenied          = errors.New("apikey: denied")
	ErrDisclosure      = errors.New("apikey: disclosure forbidden")
	ErrAlreadyRevealed = errors.New("apikey: already revealed")
	ErrNoReduction     = errors.New("apikey: no permission reduction")
	// ErrRetryHorizonExpired is the definite final answer to an exact retry or
	// recovery of a command or verification attempt whose retained evidence
	// was purged after its retry horizon: the original outcome stands, its
	// result is no longer held, and it never runs again. It is not a
	// retryable outage.
	ErrRetryHorizonExpired = errors.New("apikey: retry horizon expired")
)

// KeyID is a bounded durable identity, not a credential or generator policy.
// Existing canonical IDs, including ULIDs, must remain unchanged. The native
// composition separately owns canonical-ID policy and authenticated source maps.
type KeyID string

// NewKeyID creates a modern random ID independently of the durable ID policy.
// Existing canonical IDs are restored unchanged through ParseKeyID.
func NewKeyID() (KeyID, error) {
	id, err := identity.NewCommandID()
	if err != nil {
		return "", ErrInvalid
	}
	return KeyID(id), nil
}

// ParseKeyID validates bounded opaque identity shape without generating,
// normalizing or looking up a key. It does not certify source canonicalization.
func ParseKeyID(raw string) (KeyID, error) {
	if !scope(raw, 128) {
		return "", ErrInvalid
	}
	return KeyID(strings.Clone(raw)), nil
}

// OwnerKind is a closed tagged identity. OwnerOrganization is represented but
// not enabled by the initial native user-owned profile.
type OwnerKind uint8

const (
	OwnerKindUnspecified OwnerKind = iota
	OwnerUser
	OwnerOrganization
)

// OrganizationID preserves a canonical organization identity separately from a
// user ID. Construction establishes shape, never organization authority.
type OrganizationID string

// OwnerSpec binds exactly one identity arm and its positive authority epoch.
// Version is the owner security epoch, not its directory row revision. For an
// organization it is the terminal credential-revocation epoch, not the policy
// or membership epoch: a newer value cannot authorize an older credential.
type OwnerSpec struct {
	TenantID       identity.TenantID
	Kind           OwnerKind
	UserID         identity.UserID
	OrganizationID OrganizationID
	Version        uint64
}

// Owner is an immutable tagged value. Zero is invalid; copies share no mutable
// state. Credential ownership never implies a verified human actor.
type Owner struct{ spec OwnerSpec }

func NewOwner(s OwnerSpec) (Owner, error) {
	if !scope(string(s.TenantID), 128) || s.Version == 0 {
		return Owner{}, ErrInvalid
	}
	switch s.Kind {
	case OwnerUser:
		if !scope(string(s.UserID), 128) || s.OrganizationID != "" {
			return Owner{}, ErrInvalid
		}
	case OwnerOrganization:
		if !scope(string(s.OrganizationID), 128) || s.UserID != "" {
			return Owner{}, ErrInvalid
		}
	default:
		return Owner{}, ErrInvalid
	}
	return Owner{spec: s}, nil
}

func (o Owner) Spec() OwnerSpec { return o.spec }
func (o Owner) Version() uint64 { return o.spec.Version }
func (o Owner) Validate() error { _, err := NewOwner(o.spec); return err }

// SameIdentity ignores the epoch only; tenant, kind and typed ID must all match.
func (o Owner) SameIdentity(other Owner) bool {
	a, b := o.spec, other.spec
	return o.Validate() == nil && other.Validate() == nil && a.TenantID == b.TenantID && a.Kind == b.Kind && a.UserID == b.UserID && a.OrganizationID == b.OrganizationID
}

// Organization archive/delete advances a terminal credential epoch (shared-
// issuer SI-02); accepting a later epoch would resurrect pre-archive keys on
// restore. User owners retain their existing current-policy version semantics.
func (o Owner) admitsEpoch(recorded Owner) bool {
	if o.spec.Kind == OwnerOrganization {
		return o.Version() == recorded.Version()
	}
	return o.Version() >= recorded.Version()
}
func (Owner) Format(s fmt.State, _ rune)   { io.WriteString(s, "apikey.Owner(redacted)") }
func (Owner) MarshalJSON() ([]byte, error) { return nil, ErrDisclosure }

// PermissionReductionDisposition is immutable configuration, never caller
// choice. A narrowing decision cannot silently become a revocation or vice versa.
type PermissionReductionDisposition uint8

const (
	PermissionReductionUnspecified PermissionReductionDisposition = iota
	PermissionReductionNarrow
	PermissionReductionRevoke
)

// ConfigurationState distinguishes issuance from retained verification.
// Non-active modern revisions require explicit bounded migration selection.
// Legacy SHA-256 retains its separate verify-only/disabled profile.
type ConfigurationState uint8

const (
	ConfigurationUnspecified ConfigurationState = iota
	ConfigurationActive
	ConfigurationVerifyOnly
	ConfigurationDeprecated
	ConfigurationDisabled
)

type QuotaPolicy uint8

const (
	QuotaUnspecified QuotaPolicy = iota
	QuotaUnlimited
	QuotaTokenBucket
)

type CachePolicy uint8

const (
	CacheUnspecified CachePolicy = iota
	CacheDisabled
)

// ConfigurationAlgorithm is selected by trusted server configuration, never by
// the presented token. Zero preserves the existing modern HMAC-SHA-256 profile
// and its exact retained JSON/fingerprint representation.
type ConfigurationAlgorithm uint8

const (
	AlgorithmModernHMACSHA256 ConfigurationAlgorithm = iota
	AlgorithmLegacySHA256V1
)

// ConfigurationSpec selects modern HMAC-SHA-256/32-byte idk_ issuance or an
// explicit verify-only historical bare SHA-256 profile.
// Revision identifies immutable behavior; server-owned ID/revision must be
// selected from stored metadata, never inferred from presented secret text.
// Read, clock and decision budgets fit the shared issuer's 30-second bound.
type ConfigurationSpec struct {
	Algorithm ConfigurationAlgorithm `json:",omitempty"`
	// AllowLegacyNoExpiry preserves an absent historical expiry only for a
	// selected verify-only legacy profile. It never permits modern issuance
	// without expiry or extends authoritative validity evidence.
	AllowLegacyNoExpiry                                                bool `json:",omitempty"`
	ID                                                                 string
	Revision                                                           uint64
	State                                                              ConfigurationState
	Issuer, Environment, Audience                                      string
	PermissionReduction                                                PermissionReductionDisposition
	MaximumLifetime, MaximumRead, ClockUncertainty, DecisionRaceBudget time.Duration
	Quota                                                              QuotaPolicy
	// TokenBucket is required only for QuotaTokenBucket. Zero is omitted so
	// existing unlimited configuration fingerprints remain byte-identical.
	TokenBucket TokenBucketPolicy `json:",omitzero"`
	Cache       CachePolicy
}

// Configuration freezes one explicit profile. Zero and unsupported selections
// deny; construction performs no policy callback, I/O or secret generation.
type Configuration struct {
	spec ConfigurationSpec
	// Only the explicit revision resolver can install this bound. It is not
	// part of immutable stored profile bytes or an independent source authority.
	verificationUntil time.Time
}

// ConfigurationAuthorityBinding is the independent API-key lifecycle dimension
// scoped to tenant plus configuration ID. The identity-platform lifecycle
// contract names this aggregate lifecycle.dimension.api_key. It is not a key's
// credential-security epoch or root version: changing key A advances this
// dimension without rewriting or revoking key B's independent credential root.
// This structural value grants no authority; the native owner must read/fence
// the real aggregate and preserve the earliest original evidence timestamps.
type ConfigurationAuthorityBinding struct {
	TenantID        identity.TenantID
	ConfigurationID string
	Version         uint64
}

// Validate requires the exact expected tenant/configuration and a positive
// full-width epoch. Only mutations reject an exhausted, non-incrementable epoch.
func (b ConfigurationAuthorityBinding) Validate(tenant identity.TenantID, configurationID string) error {
	if !scope(string(tenant), 128) || !scope(configurationID, 128) || b.TenantID != tenant || b.ConfigurationID != configurationID || b.Version == 0 {
		return ErrInvalid
	}
	return nil
}
func (ConfigurationAuthorityBinding) Format(s fmt.State, _ rune) {
	io.WriteString(s, "apikey.ConfigurationAuthorityBinding(redacted)")
}
func (ConfigurationAuthorityBinding) MarshalJSON() ([]byte, error) { return nil, ErrDisclosure }

func NewConfiguration(s ConfigurationSpec) (Configuration, error) {
	if s.AllowLegacyNoExpiry && s.Algorithm != AlgorithmLegacySHA256V1 {
		return Configuration{}, ErrInvalid
	}
	stateValid := s.Algorithm == AlgorithmModernHMACSHA256 && (s.State == ConfigurationActive || s.State == ConfigurationVerifyOnly || s.State == ConfigurationDeprecated || s.State == ConfigurationDisabled) || s.Algorithm == AlgorithmLegacySHA256V1 && (s.State == ConfigurationVerifyOnly || s.State == ConfigurationDisabled)
	quotaValid := s.Quota == QuotaUnlimited && s.TokenBucket == (TokenBucketPolicy{}) || s.Quota == QuotaTokenBucket && s.Algorithm == AlgorithmModernHMACSHA256 && s.TokenBucket.Validate() == nil
	if !scope(s.ID, 128) || s.Revision == 0 || !stateValid || !scope(s.Issuer, 256) || !scope(s.Environment, 128) || !scope(s.Audience, 256) || s.PermissionReduction < PermissionReductionNarrow || s.PermissionReduction > PermissionReductionRevoke || s.MaximumLifetime <= 0 || s.Algorithm == AlgorithmModernHMACSHA256 && s.MaximumLifetime > 365*24*time.Hour || s.MaximumRead <= 0 || s.MaximumRead > 10*time.Second || s.ClockUncertainty < 0 || s.DecisionRaceBudget < 0 || s.ClockUncertainty > 10*time.Second || s.DecisionRaceBudget > 10*time.Second-s.ClockUncertainty || !quotaValid || s.Cache != CacheDisabled {
		return Configuration{}, ErrInvalid
	}
	return Configuration{spec: s}, nil
}
func (c Configuration) Spec() ConfigurationSpec { return c.spec }
func (c Configuration) Validate() error {
	if _, err := NewConfiguration(c.spec); err != nil {
		return err
	}
	if !c.verificationUntil.IsZero() && (c.spec.Algorithm != AlgorithmModernHMACSHA256 || !retainedModernState(c.spec.State) || !revisionDeadline(c.verificationUntil)) {
		return ErrInvalid
	}
	return nil
}
func (c Configuration) AllowsIssuance() bool {
	return c.Validate() == nil && c.spec.State == ConfigurationActive
}

// AllowsVerification reports structural profile selection, not current
// freshness. Authoritative use must call AllowsVerificationAt with its actual
// clock; a copied resolved profile cannot renew its private migration deadline.
func (c Configuration) AllowsVerification() bool {
	if c.Validate() != nil {
		return false
	}
	if c.spec.Algorithm == AlgorithmLegacySHA256V1 {
		return c.spec.State == ConfigurationVerifyOnly
	}
	return c.spec.State == ConfigurationActive || retainedModernState(c.spec.State) && !c.verificationUntil.IsZero()
}

func scope(s string, maximum int) bool {
	if len(s) == 0 || len(s) > maximum || !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if r <= ' ' || r == 0x7f {
			return false
		}
	}
	return true
}
