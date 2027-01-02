package oauth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

type roleSnapshotClock struct{ at time.Time }

func (c roleSnapshotClock) Now() time.Time { return c.at }

func roleSnapshotPolicy(t *testing.T, age time.Duration) OAuth2RoleSnapshotPolicy {
	t.Helper()
	policy, err := NewOAuth2RoleSnapshotPolicy(OAuth2RoleSnapshotPolicySpec{EndpointContractID: "ordinary-role-response-v1", SnapshotClaim: "roles.updated_at", MaximumAge: age})
	if err != nil {
		t.Fatal(err)
	}
	return policy
}

func roleSnapshotParser(t *testing.T, selected bool) (*OAuth2UserInfoProvider, time.Time) {
	t.Helper()
	now := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	p := &OAuth2UserInfoProvider{
		config:     OIDCConfig{ID: "ordinary-provider", Version: 7, Issuer: "https://identity.example", Clock: roleSnapshotClock{now.Add(time.Second)}, MaxResponseBytes: 4096},
		profile:    OAuth2UserInfoProfile{Details: OAuth2UserInfoDetails{UserInfoEndpoint: "https://identity.example/identity", SubjectClaim: "sub", SubjectEncoding: OAuth2StringSubject, ProofLifetime: 10 * time.Second}},
		claimNames: []string{"role", "missing", "disabled"},
	}
	if selected {
		p.roleSnapshot = roleSnapshotPolicy(t, 5*time.Second)
	}
	return p, now
}

func TestOAuth2RoleSnapshotPolicyIsExplicitComparableAndBounded(t *testing.T) {
	zero := OAuth2RoleSnapshotPolicy{}
	if zero.Enabled() {
		t.Fatal("zero policy enabled the profile")
	}
	if _, err := zero.Spec(); err == nil {
		t.Fatal("zero policy projected a usable contract")
	}
	policy := roleSnapshotPolicy(t, time.Second)
	spec, err := policy.Spec()
	if err != nil || spec.EndpointContractID != "ordinary-role-response-v1" || spec.SnapshotClaim != "roles.updated_at" || spec.MaximumAge != time.Second {
		t.Fatal("explicit scalar selection changed", err)
	}
	_ = map[OAuth2RoleSnapshotPolicy]bool{policy: true}
	for name, change := range map[string]func(*OAuth2RoleSnapshotPolicySpec){
		"absent contract":    func(s *OAuth2RoleSnapshotPolicySpec) { s.EndpointContractID = "" },
		"long contract":      func(s *OAuth2RoleSnapshotPolicySpec) { s.EndpointContractID = strings.Repeat("a", 129) },
		"non-ASCII contract": func(s *OAuth2RoleSnapshotPolicySpec) { s.EndpointContractID = "ordinary-ä" },
		"absent field":       func(s *OAuth2RoleSnapshotPolicySpec) { s.SnapshotClaim = "" },
		"non-claim field":    func(s *OAuth2RoleSnapshotPolicySpec) { s.SnapshotClaim = "roles updated" },
		"zero age":           func(s *OAuth2RoleSnapshotPolicySpec) { s.MaximumAge = 0 },
		"fractional age":     func(s *OAuth2RoleSnapshotPolicySpec) { s.MaximumAge = 1500 * time.Millisecond },
		"long age":           func(s *OAuth2RoleSnapshotPolicySpec) { s.MaximumAge = 21 * time.Second },
	} {
		t.Run(name, func(t *testing.T) {
			candidate := spec
			change(&candidate)
			if _, err := NewOAuth2RoleSnapshotPolicy(candidate); err == nil {
				t.Fatal("incomplete or out-of-profile selection accepted")
			}
		})
	}
	if _, err := NewOAuth2RoleSnapshotPolicy(OAuth2RoleSnapshotPolicySpec{EndpointContractID: strings.Repeat("a", 128), SnapshotClaim: "snapshot", MaximumAge: 20 * time.Second}); err != nil {
		t.Fatal("maximum complete selection was rejected", err)
	}
}

func TestOAuth2RoleSnapshotParserBindsSameResponseAndOriginalCutoffs(t *testing.T) {
	p, observed := roleSnapshotParser(t, true)
	raw := []byte(fmt.Sprintf(`{"sub":"subject-9","role":"ordinary-member","disabled":false,"roles.updated_at":%d}`, observed.Add(-time.Second).Unix()))
	identity, err := p.projectUserInfoIdentity(context.Background(), raw, observed, observed.Add(30*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	evidence := identity.OAuth2RoleSnapshot()
	spec, err := evidence.Spec()
	if err != nil || spec.Policy != p.roleSnapshot || spec.ProviderID != "ordinary-provider" || spec.ProviderProfileVersion != 7 || spec.Issuer != p.config.Issuer || spec.IdentityEndpoint != p.profile.Details.UserInfoEndpoint || spec.ProviderSubject != "subject-9" || spec.ObservedAt != observed || spec.ResourceValidUntil != observed.Add(10*time.Second) || spec.ValidUntil != observed.Add(4*time.Second) || identity.EvidenceExpiresAt() != spec.ValidUntil {
		t.Fatal("snapshot lost same-response scope or original bounds", err)
	}
	if snapshot, err := evidence.SnapshotAt(); err != nil || snapshot != observed.Add(-time.Second) || snapshot.Location() != time.UTC {
		t.Fatal("provider snapshot was replaced or normalized", err)
	}
	if evidence.ValidateAt(spec.ValidUntil.Add(-time.Nanosecond)) != nil || evidence.ValidateAt(spec.ValidUntil) == nil || evidence.ValidateAt(observed.Add(-time.Nanosecond)) == nil {
		t.Fatal("exclusive snapshot cutoff or original observation was extended")
	}
	claims := (ExchangeResult{Identity: identity}).ObservedOAuth2Claims()
	if len(claims) != 3 || claims[0].Name() != "role" || claims[1].Kind() != OAuth2ClaimAbsent || claims[2].Kind() != OAuth2ClaimBool {
		t.Fatal("same-response role observations were dropped")
	}
	if role, ok := claims[0].StringValue(); !ok || role != "ordinary-member" {
		t.Fatal("role value changed")
	}
	if _, present := identity.AuthenticationTime(); present || !identity.IDTokenIssuedAt().IsZero() || !identity.IDTokenExpiresAt().IsZero() {
		t.Fatal("OAuth snapshot was relabelled as issuer authentication evidence")
	}
	spec.ProviderSubject = "detached-change"
	if original, _ := evidence.Spec(); original.ProviderSubject != "subject-9" {
		t.Fatal("projection mutated the original evidence")
	}
	identity, err = p.projectUserInfoIdentity(context.Background(), raw, observed, observed.Add(2*time.Second))
	if err != nil || identity.EvidenceExpiresAt() != observed.Add(2*time.Second) {
		t.Fatal("original resource expiry was renewed", err)
	}
}

func TestOAuth2RoleSnapshotParserRejectsMissingMalformedFutureAndStale(t *testing.T) {
	p, observed := roleSnapshotParser(t, true)
	valid := fmt.Sprintf("%d", observed.Unix())
	for name, raw := range map[string]string{
		"absent":                    `{"sub":"subject-9"}`,
		"null":                      `{"sub":"subject-9","roles.updated_at":null}`,
		"quoted":                    `{"sub":"subject-9","roles.updated_at":"` + valid + `"}`,
		"zero":                      `{"sub":"subject-9","roles.updated_at":0}`,
		"fraction":                  `{"sub":"subject-9","roles.updated_at":` + valid + `.0}`,
		"exponent":                  `{"sub":"subject-9","roles.updated_at":` + valid + `e0}`,
		"future":                    fmt.Sprintf(`{"sub":"subject-9","roles.updated_at":%d}`, observed.Add(time.Second).Unix()),
		"stale":                     fmt.Sprintf(`{"sub":"subject-9","roles.updated_at":%d}`, observed.Add(-5*time.Second).Unix()),
		"expired during read":       fmt.Sprintf(`{"sub":"subject-9","roles.updated_at":%d}`, observed.Add(-4*time.Second).Unix()),
		"calendar bound":            `{"sub":"subject-9","roles.updated_at":253402300800}`,
		"nested not literal":        `{"sub":"subject-9","roles":{"updated_at":` + valid + `}}`,
		"different field case":      `{"sub":"subject-9","Roles.updated_at":` + valid + `}`,
		"duplicate field":           `{"sub":"subject-9","roles.updated_at":` + valid + `,"roles.updated_at":` + valid + `}`,
		"missing subject":           `{"role":"ordinary-member","roles.updated_at":` + valid + `}`,
		"unsupported selected role": `{"sub":"subject-9","role":[],"roles.updated_at":` + valid + `}`,
	} {
		t.Run(name, func(t *testing.T) {
			identity, err := p.projectUserInfoIdentity(context.Background(), []byte(raw), observed, time.Time{})
			var classified *Error
			if !errors.As(err, &classified) || classified.Kind() != InvalidProof || identity.Subject() != "" {
				t.Fatal("ineligible response retained identity or snapshot", err)
			}
			if _, err := identity.OAuth2RoleSnapshot().Spec(); err == nil {
				t.Fatal("denied response retained usable snapshot evidence")
			}
		})
	}
}

func TestOAuth2RoleSnapshotZeroPreservesLegacyProfileAndIdentity(t *testing.T) {
	p, observed := roleSnapshotParser(t, false)
	identity, err := p.projectUserInfoIdentity(context.Background(), []byte(`{"sub":"subject-9","role":"ordinary-member","roles.updated_at":null}`), observed, time.Time{})
	if err != nil || identity.Subject() != "subject-9" || identity.EvidenceExpiresAt() != observed.Add(10*time.Second) {
		t.Fatal("unselected identity changed", err)
	}
	zero := OAuth2RoleSnapshotEvidence{}
	if identity.OAuth2RoleSnapshot() != zero || zero.ValidateAt(observed) == nil {
		t.Fatal("unselected identity acquired evidence")
	}
	if _, err := zero.Spec(); err == nil {
		t.Fatal("zero evidence projected a usable snapshot")
	}
	if _, err := zero.SnapshotAt(); err == nil {
		t.Fatal("zero evidence returned a timestamp")
	}
	raw, err := json.Marshal(p.profile.Details)
	want := `{"UserInfoEndpoint":"https://identity.example/identity","SubjectClaim":"sub","SubjectEncoding":"string","ProofLifetime":10000000000}`
	if err != nil || string(raw) != want {
		t.Fatal("legacy profile bytes changed", err)
	}
}

func TestOAuth2RoleSnapshotPublicConstructorRetainsPolicyWithoutLegacyProfileChange(t *testing.T) {
	config := OAuth2UserInfoConfig{
		ID: "ordinary-provider", Version: 7, Issuer: "https://identity.example",
		AuthorizationEndpoint: "https://identity.example/authorize", TokenEndpoint: "https://identity.example/token",
		UserInfoEndpoint: "https://identity.example/identity", RedirectURI: "https://application.example/callback",
		ClientID: "synthetic-client-id", ClientSecret: []byte("synthetic-unused-test-only"), ClientAuthentication: ClientSecretPost,
		Scopes: []string{"identity"}, SubjectClaim: "sub", SubjectEncoding: OAuth2StringSubject, ProofLifetime: 10 * time.Second,
	}
	policy := roleSnapshotPolicy(t, 5*time.Second)
	names := []string{"role"}
	selected, err := NewSharedOAuth2UserInfoProviderWithRoleSnapshot(config, names, policy)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(selected.Close)
	ordinary, err := NewSharedOAuth2UserInfoProvider(config, names)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(ordinary.Close)
	names[0] = "mutated"
	if selected.RoleSnapshotPolicy() != policy || ordinary.RoleSnapshotPolicy().Enabled() || selected.provider.claimNames[0] != "role" {
		t.Fatal("explicit selection or detached role claims changed")
	}
	before, err := json.Marshal(ordinary.Profile())
	if err != nil {
		t.Fatal(err)
	}
	after, err := json.Marshal(selected.Profile())
	if err != nil || string(before) != string(after) {
		t.Fatal("selected constructor rewrote legacy profile bytes", err)
	}
	var absent *SharedOAuth2UserInfoProvider
	if absent.RoleSnapshotPolicy().Enabled() {
		t.Fatal("nil provider acquired selection")
	}
	for _, candidate := range []struct {
		policy OAuth2RoleSnapshotPolicy
		claims []string
	}{
		{OAuth2RoleSnapshotPolicy{}, nil},
		{policy, []string{"roles.updated_at"}},
	} {
		if provider, err := NewSharedOAuth2UserInfoProviderWithRoleSnapshot(config, candidate.claims, candidate.policy); err == nil || provider != nil {
			t.Fatal("zero or conflicting integer/scalar selection accepted")
		}
	}
	config.SubjectClaim = "roles.updated_at"
	if provider, err := NewSharedOAuth2UserInfoProviderWithRoleSnapshot(config, nil, policy); err == nil || provider != nil {
		t.Fatal("snapshot time was configured as stable subject")
	}
	// A valid selection over a provider configuration the shared constructor
	// refuses is refused too.
	config.SubjectClaim, config.TokenEndpoint = "sub", "https://other.example/token"
	if provider, err := NewSharedOAuth2UserInfoProviderWithRoleSnapshot(config, nil, policy); err == nil || provider != nil {
		t.Fatal("a valid selection adopted an invalid provider configuration")
	}
}

func TestOAuth2RoleSnapshotPositiveTimestampBoundaryAndRedaction(t *testing.T) {
	p, _ := roleSnapshotParser(t, true)
	observed := time.Unix(1, 0).UTC()
	p.config.Clock = roleSnapshotClock{observed.Add(time.Second)}
	if _, err := p.projectUserInfoIdentity(context.Background(), []byte(`{"sub":"subject-9","roles.updated_at":0}`), observed, time.Time{}); err == nil {
		t.Fatal("fresh epoch zero bypassed positive timestamp contract")
	}
	identity, err := p.projectUserInfoIdentity(context.Background(), []byte(`{"sub":"subject-9","roles.updated_at":1}`), observed, time.Time{})
	if err != nil {
		t.Fatal("first positive timestamp was refused", err)
	}
	evidence := identity.OAuth2RoleSnapshot()
	if snapshot, err := evidence.SnapshotAt(); err != nil || snapshot != observed {
		t.Fatal("positive timestamp changed", err)
	}
	spec, err := evidence.Spec()
	if err != nil {
		t.Fatal(err)
	}
	policySpec, _ := p.roleSnapshot.Spec()
	for _, value := range []any{p.roleSnapshot, policySpec, evidence, spec} {
		for _, format := range []string{"%v", "%+v", "%#v"} {
			printed := fmt.Sprintf(format, value)
			if !strings.Contains(printed, "redacted") || strings.Contains(printed, "subject-9") || strings.Contains(printed, "identity.example") || strings.Contains(printed, "ordinary-role-response-v1") {
				t.Fatal("snapshot diagnostics disclosed response or configuration")
			}
		}
		if _, err := json.Marshal(value); err == nil {
			t.Fatal("snapshot metadata was implicitly serialized")
		}
	}
}
