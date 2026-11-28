package session

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
)

func ssoRecoverySpec(t *testing.T) SSORecoverySessionSpec {
	t.Helper()
	issued := time.Date(2026, 11, 28, 12, 0, 0, 0, time.FixedZone("original", 3600))
	csrf, err := NewCSRFState(CSRFStateSpec{
		Binding:    CSRFBinding{TenantID: "tenant-recovery", SessionID: "AQEBAQEBAQEBAQEBAQEBAQ", SessionVersion: 1},
		KeyVersion: 3, Digest: [32]byte{1},
	})
	if err != nil {
		t.Fatal(err)
	}
	return SSORecoverySessionSpec{
		TenantID: "tenant-recovery", OrganizationID: "organization-recovery", RecipientID: "recipient-recovery",
		SessionID: "AQEBAQEBAQEBAQEBAQEBAQ", ConsumeCommandID: "AgICAgICAgICAgICAgICAg",
		PreAuthID: "AwMDAwMDAwMDAwMDAwMDAw", CapabilityID: "capability-recovery",
		Origin: "https://recovery.example.test", Audience: "recovery-console", PolicyVersion: 7,
		IssuedAt: issued, ExpiresAt: issued.Add(5 * time.Minute),
		PreAuthExpiresAt: issued.Add(6 * time.Minute), CapabilityExpiresAt: issued.Add(7 * time.Minute),
		Lookup: TokenDigest{KeyVersion: 2, Sum: [32]byte{2}}, CSRF: csrf,
	}
}

func TestSSORecoverySessionPreservesExactDetachedBindings(t *testing.T) {
	spec := ssoRecoverySpec(t)
	s, err := NewSSORecoverySession(spec)
	if err != nil {
		t.Fatal(err)
	}
	got, err := s.Bindings()
	if err != nil || got != spec {
		t.Fatalf("original bindings changed: %v", err)
	}
	got.OrganizationID = "changed"
	got.Lookup.Sum[0]++
	got.CSRF = CSRFState{}
	stored, err := s.Bindings()
	if err != nil || stored != spec {
		t.Fatal("projection mutation changed retained state")
	}
}

func TestSSORecoverySessionRejectsInvalidStructuralInput(t *testing.T) {
	cases := map[string]func(*SSORecoverySessionSpec){
		"tenant missing":               func(s *SSORecoverySessionSpec) { s.TenantID = "" },
		"tenant oversized":             func(s *SSORecoverySessionSpec) { s.TenantID = identity.TenantID(strings.Repeat("t", 129)) },
		"organization missing":         func(s *SSORecoverySessionSpec) { s.OrganizationID = "" },
		"organization control":         func(s *SSORecoverySessionSpec) { s.OrganizationID = "org\n" },
		"recipient missing":            func(s *SSORecoverySessionSpec) { s.RecipientID = "" },
		"recipient oversized":          func(s *SSORecoverySessionSpec) { s.RecipientID = identity.UserID(strings.Repeat("u", 129)) },
		"session noncanonical":         func(s *SSORecoverySessionSpec) { s.SessionID = "not-command" },
		"consume command noncanonical": func(s *SSORecoverySessionSpec) { s.ConsumeCommandID = "not-command" },
		"preauth noncanonical":         func(s *SSORecoverySessionSpec) { s.PreAuthID = "not-preauth" },
		"capability missing":           func(s *SSORecoverySessionSpec) { s.CapabilityID = "" },
		"capability oversized":         func(s *SSORecoverySessionSpec) { s.CapabilityID = strings.Repeat("c", 129) },
		"origin path":                  func(s *SSORecoverySessionSpec) { s.Origin += "/recovery" },
		"origin insecure":              func(s *SSORecoverySessionSpec) { s.Origin = "http://recovery.example.test" },
		"audience missing":             func(s *SSORecoverySessionSpec) { s.Audience = "" },
		"audience oversized":           func(s *SSORecoverySessionSpec) { s.Audience = strings.Repeat("a", 129) },
		"policy zero":                  func(s *SSORecoverySessionSpec) { s.PolicyVersion = 0 },
		"policy cannot advance":        func(s *SSORecoverySessionSpec) { s.PolicyVersion = ^uint64(0) },
		"issued zero":                  func(s *SSORecoverySessionSpec) { s.IssuedAt = time.Time{} },
		"expiry zero":                  func(s *SSORecoverySessionSpec) { s.ExpiresAt = time.Time{} },
		"ttl zero":                     func(s *SSORecoverySessionSpec) { s.ExpiresAt = s.IssuedAt },
		"ttl negative":                 func(s *SSORecoverySessionSpec) { s.ExpiresAt = s.IssuedAt.Add(-time.Nanosecond) },
		"ttl too long":                 func(s *SSORecoverySessionSpec) { s.ExpiresAt = s.IssuedAt.Add(5*time.Minute + time.Nanosecond) },
		"original time normalizes outside durable range": func(s *SSORecoverySessionSpec) {
			s.IssuedAt = time.Date(1, time.January, 1, 0, 30, 0, 0, time.FixedZone("ahead", 3600))
			s.ExpiresAt = s.IssuedAt.Add(time.Minute)
			s.PreAuthExpiresAt, s.CapabilityExpiresAt = s.ExpiresAt, s.ExpiresAt
		},
		"preauth expired":           func(s *SSORecoverySessionSpec) { s.PreAuthExpiresAt = s.IssuedAt },
		"preauth bounds ttl":        func(s *SSORecoverySessionSpec) { s.PreAuthExpiresAt = s.ExpiresAt.Add(-time.Nanosecond) },
		"capability expiry missing": func(s *SSORecoverySessionSpec) { s.CapabilityExpiresAt = time.Time{} },
		"capability bounds ttl":     func(s *SSORecoverySessionSpec) { s.CapabilityExpiresAt = s.ExpiresAt.Add(-time.Nanosecond) },
		"lookup unnamed":            func(s *SSORecoverySessionSpec) { s.Lookup.KeyVersion = 0 },
		"lookup zero":               func(s *SSORecoverySessionSpec) { s.Lookup.Sum = [32]byte{} },
		"csrf missing":              func(s *SSORecoverySessionSpec) { s.CSRF = CSRFState{} },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			spec := ssoRecoverySpec(t)
			mutate(&spec)
			got, err := NewSSORecoverySession(spec)
			if !errors.Is(err, ErrInvalidSSORecoverySession) {
				t.Fatalf("invalid input accepted: %v", err)
			}
			if _, err := got.Bindings(); !errors.Is(err, ErrInvalidSSORecoverySession) {
				t.Fatal("invalid construction retained state")
			}
		})
	}
}

func TestSSORecoverySessionRequiresExactCSRFBinding(t *testing.T) {
	for _, mutate := range []func(*CSRFStateSpec){
		func(s *CSRFStateSpec) { s.Binding.TenantID = "other" },
		func(s *CSRFStateSpec) { s.Binding.SessionID = "AgICAgICAgICAgICAgICAg" },
		func(s *CSRFStateSpec) { s.Binding.SessionVersion = 2 },
	} {
		spec := ssoRecoverySpec(t)
		csrfSpec, _ := spec.CSRF.Bindings()
		mutate(&csrfSpec)
		spec.CSRF, _ = NewCSRFState(csrfSpec)
		if _, err := NewSSORecoverySession(spec); !errors.Is(err, ErrInvalidSSORecoverySession) {
			t.Fatal("cross-bound CSRF accepted")
		}
	}
}

func TestSSORecoverySessionMatchesOnlyExactEmergencyDisable(t *testing.T) {
	spec := ssoRecoverySpec(t)
	s, err := NewSSORecoverySession(spec)
	if err != nil {
		t.Fatal(err)
	}
	match := func(now time.Time, b SSORecoverySessionSpec) bool {
		return s.MatchesEnforcementDisable(now, b.TenantID, b.OrganizationID, b.RecipientID, b.PolicyVersion, b.Origin, b.Audience)
	}
	for _, now := range []time.Time{spec.IssuedAt, spec.ExpiresAt.Add(-time.Nanosecond)} {
		if !match(now, spec) {
			t.Fatal("exact live binding denied")
		}
	}
	for _, now := range []time.Time{{}, spec.IssuedAt.Add(-time.Nanosecond), spec.ExpiresAt, spec.ExpiresAt.Add(time.Nanosecond)} {
		if match(now, spec) {
			t.Fatal("outside half-open original lifetime accepted")
		}
	}
	for _, mutate := range []func(*SSORecoverySessionSpec){
		func(b *SSORecoverySessionSpec) { b.TenantID = "other" },
		func(b *SSORecoverySessionSpec) { b.OrganizationID = "other" },
		func(b *SSORecoverySessionSpec) { b.RecipientID = "other" },
		func(b *SSORecoverySessionSpec) { b.PolicyVersion-- },
		func(b *SSORecoverySessionSpec) { b.PolicyVersion++ },
		func(b *SSORecoverySessionSpec) { b.Origin += "/" },
		func(b *SSORecoverySessionSpec) { b.Audience = "other" },
	} {
		other := spec
		mutate(&other)
		if match(spec.IssuedAt, other) {
			t.Fatal("changed emergency-disable scope accepted")
		}
	}
	if (SSORecoverySession{}).MatchesEnforcementDisable(spec.IssuedAt, spec.TenantID, spec.OrganizationID, spec.RecipientID, spec.PolicyVersion, spec.Origin, spec.Audience) {
		t.Fatal("zero session accepted")
	}
}

func TestSSORecoverySessionRedactsImplicitRepresentations(t *testing.T) {
	spec := ssoRecoverySpec(t)
	s, err := NewSSORecoverySession(spec)
	if err != nil {
		t.Fatal(err)
	}
	for _, value := range []SSORecoverySession{s, {}} {
		for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x"} {
			if got := fmt.Sprintf(verb, value); got != "[REDACTED]" {
				t.Fatalf("unexpected implicit representation for %s: %s", verb, got)
			}
		}
		if _, err := json.Marshal(value); !errors.Is(err, ErrSecretSerialization) {
			t.Fatalf("JSON serialization not denied: %v", err)
		}
		if _, err := value.MarshalText(); !errors.Is(err, ErrSecretSerialization) {
			t.Fatalf("text serialization not denied: %v", err)
		}
	}
}
