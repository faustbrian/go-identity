package oauth

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"slices"
	"strconv"
	"time"
)

// OAuth2RoleSnapshotPolicySpec declares a trusted configured identity-endpoint
// guarantee: SnapshotClaim timestamps the same role-bearing, subject-bound
// response, not an arbitrary profile update, issuer assertion or local read.
// EndpointContractID is 1..128 non-space printable ASCII bytes. SnapshotClaim
// uses the existing exact scalar claim-name grammar; dots are literal, not paths.
// MaximumAge is an explicit 1..20 whole seconds with no default. Configuration
// does not authenticate or establish any real provider's guarantee.
type OAuth2RoleSnapshotPolicySpec struct {
	EndpointContractID string
	SnapshotClaim      string
	MaximumAge         time.Duration
}

// OAuth2RoleSnapshotPolicy is an immutable comparable optional selection.
// Zero is unselected; only the explicit shared identity-endpoint constructor
// consumes a selected value. No named/distinct-route provider is selected.
type OAuth2RoleSnapshotPolicy struct{ spec OAuth2RoleSnapshotPolicySpec }

// NewOAuth2RoleSnapshotPolicy rejects partial selections and implicit or
// fractional ages. Invalid selection returns InvalidInput without I/O.
func NewOAuth2RoleSnapshotPolicy(spec OAuth2RoleSnapshotPolicySpec) (OAuth2RoleSnapshotPolicy, error) {
	if len(spec.EndpointContractID) < 1 || len(spec.EndpointContractID) > 128 || !oauth2UserInfoClaimName(spec.SnapshotClaim) ||
		spec.MaximumAge < time.Second || spec.MaximumAge > 20*time.Second || spec.MaximumAge%time.Second != 0 {
		return OAuth2RoleSnapshotPolicy{}, failure(InvalidInput, nil)
	}
	for _, char := range []byte(spec.EndpointContractID) {
		if char < '!' || char > '~' {
			return OAuth2RoleSnapshotPolicy{}, failure(InvalidInput, nil)
		}
	}
	return OAuth2RoleSnapshotPolicy{spec: spec}, nil
}

// Enabled distinguishes explicit selection from backward-compatible absence.
func (p OAuth2RoleSnapshotPolicy) Enabled() bool { return p.spec.EndpointContractID != "" }

// Spec returns the exact scalar configuration, or InvalidInput for zero.
func (p OAuth2RoleSnapshotPolicy) Spec() (OAuth2RoleSnapshotPolicySpec, error) {
	if !p.Enabled() {
		return OAuth2RoleSnapshotPolicySpec{}, failure(InvalidInput, nil)
	}
	return p.spec, nil
}

// NewSharedOAuth2UserInfoProviderWithRoleSnapshot opts into provider-attested
// snapshot extraction in the existing protected response owner. The timestamp
// field must be distinct from the stable subject and selected scalar claims:
// it is a JSON integer, not a string/bool mapping value. All existing response,
// transport, claim, custody and no-retry bounds remain. Zero policy is invalid.
// No I/O occurs. Close the returned provider after admitted calls finish.
func NewSharedOAuth2UserInfoProviderWithRoleSnapshot(c OAuth2UserInfoConfig, claimNames []string, policy OAuth2RoleSnapshotPolicy) (*SharedOAuth2UserInfoProvider, error) {
	selection, err := policy.Spec()
	if err != nil || selection.SnapshotClaim == c.SubjectClaim || slices.Contains(claimNames, selection.SnapshotClaim) {
		return nil, failure(InvalidInput, nil)
	}
	provider, err := NewSharedOAuth2UserInfoProvider(c, claimNames)
	if err != nil {
		return nil, err
	}
	provider.provider.roleSnapshot = policy
	return provider, nil
}

// RoleSnapshotPolicy returns the immutable retained selection. Nil and ordinary
// providers return zero. Native consumers must retain and compare this selection
// separately from the unchanged legacy OAuth2UserInfoProfile before using it.
func (p *SharedOAuth2UserInfoProvider) RoleSnapshotPolicy() OAuth2RoleSnapshotPolicy {
	if p == nil || p.provider == nil {
		return OAuth2RoleSnapshotPolicy{}
	}
	return p.provider.roleSnapshot
}

// OAuth2RoleSnapshotEvidenceSpec is a detached projection from the existing
// authenticated response owner. Its exact policy, provider/profile, endpoint
// and stable subject bind it to the same response as ObservedOAuth2Claims.
// SnapshotUnixSeconds is the original canonical positive JSON integer, in
// 1..253402300799. It is not an issuer/authentication or callback timestamp.
// ObservedAt and ResourceValidUntil are the original bounded resource-read
// observation and cutoff. ValidUntil is exclusive, capped by both that cutoff
// and snapshot+MaximumAge. Callback/native authority must be capped separately
// by its owning consumer; this wire value cannot renew or grant it.
type OAuth2RoleSnapshotEvidenceSpec struct {
	Policy                 OAuth2RoleSnapshotPolicy
	ProviderID             string
	ProviderProfileVersion uint64
	Issuer                 string
	IdentityEndpoint       string
	ProviderSubject        string
	SnapshotUnixSeconds    string
	ObservedAt             time.Time
	ResourceValidUntil     time.Time
	ValidUntil             time.Time
}

// OAuth2RoleSnapshotEvidence is immutable, comparable neutral response evidence.
// Only the protected identity-response owner can create it. Zero is absent, not
// fresh evidence; no public constructor mints claims from arbitrary input.
type OAuth2RoleSnapshotEvidence struct {
	spec  OAuth2RoleSnapshotEvidenceSpec
	valid bool
}

// OAuth2RoleSnapshot returns the original selected identity-endpoint evidence.
// Ordinary OAuth2 and OIDC identities return zero. This grants no role, account,
// membership, issuer-assertion or native authorization authority.
func (i ProviderIdentity) OAuth2RoleSnapshot() OAuth2RoleSnapshotEvidence {
	return i.oauth2RoleSnapshot
}

// Spec returns a detached comparable projection, or InvalidInput for zero.
func (e OAuth2RoleSnapshotEvidence) Spec() (OAuth2RoleSnapshotEvidenceSpec, error) {
	if !e.valid {
		return OAuth2RoleSnapshotEvidenceSpec{}, failure(InvalidInput, nil)
	}
	return e.spec, nil
}

// SnapshotAt returns the original exact UTC whole-second provider instant.
// It never substitutes a read or callback time. Zero returns InvalidInput.
func (e OAuth2RoleSnapshotEvidence) SnapshotAt() (time.Time, error) {
	if !e.valid {
		return time.Time{}, failure(InvalidInput, nil)
	}
	seconds, _ := strconv.ParseInt(e.spec.SnapshotUnixSeconds, 10, 64)
	return time.Unix(seconds, 0).UTC(), nil
}

// ValidateAt rechecks exclusive freshness against a trusted clock, rejecting a
// clock before the original observation. It grants no callback/native authority.
func (e OAuth2RoleSnapshotEvidence) ValidateAt(now time.Time) error {
	if !e.valid || now.IsZero() || now.Before(e.spec.ObservedAt) || !now.Before(e.spec.ValidUntil) {
		return failure(InvalidProof, nil)
	}
	return nil
}

func (p *OAuth2UserInfoProvider) projectRoleSnapshot(fields map[string]any, identity ProviderIdentity, observation, resourceUntil time.Time) (OAuth2RoleSnapshotEvidence, bool) {
	selection := p.roleSnapshot.spec
	number, ok := fields[selection.SnapshotClaim].(json.Number)
	if !ok {
		return OAuth2RoleSnapshotEvidence{}, false
	}
	seconds, err := number.Int64()
	if err != nil || seconds <= 0 || seconds > 253402300799 || number.String() != strconv.FormatInt(seconds, 10) {
		return OAuth2RoleSnapshotEvidence{}, false
	}
	snapshot := time.Unix(seconds, 0).UTC()
	if snapshot.After(observation) {
		return OAuth2RoleSnapshotEvidence{}, false
	}
	until := snapshot.Add(selection.MaximumAge)
	if resourceUntil.Before(until) {
		until = resourceUntil
	}
	return OAuth2RoleSnapshotEvidence{valid: true, spec: OAuth2RoleSnapshotEvidenceSpec{
		Policy: p.roleSnapshot, ProviderID: identity.provider, ProviderProfileVersion: p.config.Version,
		Issuer: identity.issuer, IdentityEndpoint: p.profile.Details.UserInfoEndpoint, ProviderSubject: identity.subject,
		SnapshotUnixSeconds: number.String(), ObservedAt: observation.UTC(), ResourceValidUntil: resourceUntil.UTC(), ValidUntil: until.UTC(),
	}}, true
}

func (OAuth2RoleSnapshotPolicy) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("oauth.OAuth2RoleSnapshotPolicy(redacted)"))
}
func (OAuth2RoleSnapshotPolicy) LogValue() slog.Value {
	return slog.StringValue("oauth.OAuth2RoleSnapshotPolicy(redacted)")
}
func (OAuth2RoleSnapshotPolicy) MarshalJSON() ([]byte, error) { return nil, failure(InvalidInput, nil) }
func (OAuth2RoleSnapshotPolicy) MarshalText() ([]byte, error) { return nil, failure(InvalidInput, nil) }
func (OAuth2RoleSnapshotPolicySpec) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("oauth.OAuth2RoleSnapshotPolicySpec(redacted)"))
}
func (OAuth2RoleSnapshotPolicySpec) LogValue() slog.Value {
	return slog.StringValue("oauth.OAuth2RoleSnapshotPolicySpec(redacted)")
}
func (OAuth2RoleSnapshotPolicySpec) MarshalJSON() ([]byte, error) {
	return nil, failure(InvalidInput, nil)
}
func (OAuth2RoleSnapshotPolicySpec) MarshalText() ([]byte, error) {
	return nil, failure(InvalidInput, nil)
}
func (OAuth2RoleSnapshotEvidence) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("oauth.OAuth2RoleSnapshotEvidence(redacted)"))
}
func (OAuth2RoleSnapshotEvidence) LogValue() slog.Value {
	return slog.StringValue("oauth.OAuth2RoleSnapshotEvidence(redacted)")
}
func (OAuth2RoleSnapshotEvidence) MarshalJSON() ([]byte, error) {
	return nil, failure(InvalidInput, nil)
}
func (OAuth2RoleSnapshotEvidence) MarshalText() ([]byte, error) {
	return nil, failure(InvalidInput, nil)
}
func (OAuth2RoleSnapshotEvidenceSpec) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("oauth.OAuth2RoleSnapshotEvidenceSpec(redacted)"))
}
func (OAuth2RoleSnapshotEvidenceSpec) LogValue() slog.Value {
	return slog.StringValue("oauth.OAuth2RoleSnapshotEvidenceSpec(redacted)")
}
func (OAuth2RoleSnapshotEvidenceSpec) MarshalJSON() ([]byte, error) {
	return nil, failure(InvalidInput, nil)
}
func (OAuth2RoleSnapshotEvidenceSpec) MarshalText() ([]byte, error) {
	return nil, failure(InvalidInput, nil)
}
