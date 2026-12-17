package mfa_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
)

func adminRecoveryCapabilityFixture() (mfa.AdminMFARecoveryCapabilityProfileConfig, mfa.AdminMFARecoveryCapabilitySpec) {
	issued := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	return mfa.AdminMFARecoveryCapabilityProfileConfig{Issuer: "https://identity.test", Audience: "admin-account-recovery"}, mfa.AdminMFARecoveryCapabilitySpec{
		TenantID: "tenant", UserID: "target", CapabilityID: "AAAAAAAAAAAAAAAAAAAABQ", IssueCommandID: "AAAAAAAAAAAAAAAAAAAABg",
		ResetCommandID: "AAAAAAAAAAAAAAAAAAAAAQ", ResetFactorAuthorityVersion: 8,
		ResetCascadeID: "AAAAAAAAAAAAAAAAAAAABA", ResetCascadeGeneration: 1,
		IdentifierKind: identity.IdentifierEmail, IdentifierID: "verified-channel", IdentifierVersion: 3, VerificationVersion: 5,
		UserAuthorityVersion: 7, IdentifierAuthorityVersion: 9, CredentialAuthorityVersion: 11,
		IssuedAt: issued, ExpiresAt: issued.Add(5 * time.Minute),
	}
}

func TestAdminMFARecoveryCapabilityPreparationDefersIDToNativeIssuer(t *testing.T) {
	config, original := adminRecoveryCapabilityFixture()
	profile, err := mfa.NewAdminMFARecoveryCapabilityProfile(config)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := profile.PreparePayload(original); err == nil {
		t.Fatal("preparation accepted a caller-selected capability ID")
	}
	preparation := original
	preparation.CapabilityID = ""
	if _, err := profile.Payload(preparation); err == nil {
		t.Fatal("final payload accepted a missing issuer-selected ID")
	}
	tmpl, err := profile.PreparePayload(preparation)
	if err != nil || tmpl.ID != "" {
		t.Fatal("preparation did not leave the ID to the existing native issuer", err)
	}
	tmpl.ID = original.CapabilityID
	final, err := profile.Payload(original)
	if err != nil || !reflect.DeepEqual(tmpl, final) {
		t.Fatal("issuer-selected ID changed more than the native ID field", err)
	}
	now := original.IssuedAt.Add(time.Second)
	grant := verifiedAdminRecoveryCapability(t, tmpl, now)
	if err := profile.Authorize(grant, original, now); err != nil {
		t.Fatal("genuinely signed issuer-selected ID did not match original scope", err)
	}
	original.CapabilityID = "AAAAAAAAAAAAAAAAAAAABw"
	if err := profile.Authorize(grant, original, now); err == nil {
		t.Fatal("replaced capability ID authorized the original grant")
	}
}

// This uses the genuine pinned capability/v2 signing/verification boundary,
// never a caller-constructed Grant or verification bypass. It does not create
// durable issuance/consumption/rotation, an authenticated session or delivery.
func verifiedAdminRecoveryCapability(t *testing.T, payload capability.Payload, now time.Time) capability.Grant {
	t.Helper()
	key := bytes.Repeat([]byte{98}, 32)
	signer, err := capability.NewHMACSHA256Signer("admin-recovery-fixture", key)
	if err != nil {
		t.Fatal("fixture signer rejected")
	}
	verifier, err := capability.NewHMACSHA256Verifier(key)
	if err != nil {
		t.Fatal("fixture verifier rejected")
	}
	resolver, err := capability.NewKeySet([]capability.Key{{Issuer: payload.Issuer, ID: "admin-recovery-fixture", Verifier: verifier}})
	if err != nil {
		t.Fatal("fixture issuer key rejected")
	}
	service, err := capability.NewService(capability.ServiceConfig{Issuer: payload.Issuer, Signer: signer, Resolver: resolver, Clock: func() time.Time { return now }, Limits: capability.DefaultLimits()})
	if err != nil {
		t.Fatal("fixture service rejected")
	}
	proof, _, err := service.Issue(context.Background(), payload)
	if err != nil {
		t.Fatal("fixture original payload could not be signed")
	}
	defer proof.Transfer(context.Background(), func(context.Context, []byte) error { return nil })
	grant, err := service.Verify(context.Background(), proof, capability.Purpose(payload.Operation), payload.Audiences[0])
	if err != nil {
		t.Fatal("genuine signed fixture could not be verified")
	}
	return grant
}

func TestAdminMFARecoveryCapabilityProfileBindsExactOriginalScope(t *testing.T) {
	config, scope := adminRecoveryCapabilityFixture()
	profile, err := mfa.NewAdminMFARecoveryCapabilityProfile(config)
	if err != nil {
		t.Fatal(err)
	}
	payload, err := profile.Payload(scope)
	if err != nil || payload.ID != scope.CapabilityID || payload.CorrelationID != string(scope.IssueCommandID) || payload.MaxUses != 1 || payload.Bearer || payload.Subject != string(scope.UserID) || payload.Tenant != string(scope.TenantID) || payload.Operation != string(mfa.AdminMFARecoveryCapabilityPurpose) || payload.Caveats["authentication.recovery_path"] != "administrator" {
		t.Fatal("original closed recovery payload rejected or altered")
	}
	encoded, err := capability.CanonicalPayload(payload, capability.DefaultLimits())
	if err != nil {
		t.Fatal("profile output violates pinned capability limits")
	}
	defer clear(encoded)
	for _, privateReference := range []string{string(scope.IdentifierID), string(scope.ResetCommandID), string(scope.ResetCascadeID)} {
		if bytes.Contains(encoded, []byte(privateReference)) {
			t.Fatal("private channel/reset reference emitted instead of scope binding")
		}
	}
	now := scope.IssuedAt.Add(time.Second)
	grant := verifiedAdminRecoveryCapability(t, payload, now)
	if err := profile.Authorize(grant, scope, now); err != nil {
		t.Fatal("genuinely verified original scope rejected")
	}
	if err := grant.Authorize(capability.Use{Issuer: config.Issuer, Audience: config.Audience, Subject: string(scope.UserID), Resource: payload.Resource, Operation: "identity.password.signin", Tenant: string(scope.TenantID), Caveats: payload.Caveats}); err == nil {
		t.Fatal("account-recovery capability authorized normal sign-in")
	}
	config.Audience = "changed-after-construction"
	payload.Caveats["mfa.scope"] = "changed-caller-output"
	payload.Audiences[0] = "changed-caller-output"
	again, err := profile.Payload(scope)
	if err != nil || again.Audiences[0] != "admin-account-recovery" || again.Caveats["mfa.scope"] == "changed-caller-output" {
		t.Fatal("caller mutation changed immutable profile or later payload")
	}
}

func TestAdminMFARecoveryCapabilityProfileDeniesEveryCrossScopeBinding(t *testing.T) {
	config, scope := adminRecoveryCapabilityFixture()
	profile, err := mfa.NewAdminMFARecoveryCapabilityProfile(config)
	if err != nil {
		t.Fatal(err)
	}
	payload, err := profile.Payload(scope)
	if err != nil {
		t.Fatal(err)
	}
	now := scope.IssuedAt.Add(2 * time.Second)
	grant := verifiedAdminRecoveryCapability(t, payload, now)
	for name, mutate := range map[string]func(*mfa.AdminMFARecoveryCapabilitySpec){
		"tenant":             func(s *mfa.AdminMFARecoveryCapabilitySpec) { s.TenantID = "other-tenant" },
		"target":             func(s *mfa.AdminMFARecoveryCapabilitySpec) { s.UserID = "other-target" },
		"root identity":      func(s *mfa.AdminMFARecoveryCapabilitySpec) { s.CapabilityID = "AAAAAAAAAAAAAAAAAAAACQ" },
		"issue command":      func(s *mfa.AdminMFARecoveryCapabilitySpec) { s.IssueCommandID = "AAAAAAAAAAAAAAAAAAAACg" },
		"reset command":      func(s *mfa.AdminMFARecoveryCapabilitySpec) { s.ResetCommandID = "AAAAAAAAAAAAAAAAAAAACw" },
		"factor successor":   func(s *mfa.AdminMFARecoveryCapabilitySpec) { s.ResetFactorAuthorityVersion++ },
		"cascade":            func(s *mfa.AdminMFARecoveryCapabilitySpec) { s.ResetCascadeID = "AAAAAAAAAAAAAAAAAAAADA" },
		"cascade generation": func(s *mfa.AdminMFARecoveryCapabilitySpec) { s.ResetCascadeGeneration++ },
		"channel":            func(s *mfa.AdminMFARecoveryCapabilitySpec) { s.IdentifierKind = identity.IdentifierPhone },
		"identifier":         func(s *mfa.AdminMFARecoveryCapabilitySpec) { s.IdentifierID = "other-channel" },
		"identifier version": func(s *mfa.AdminMFARecoveryCapabilitySpec) { s.IdentifierVersion++ },
		"verification":       func(s *mfa.AdminMFARecoveryCapabilitySpec) { s.VerificationVersion++ },
		"user epoch":         func(s *mfa.AdminMFARecoveryCapabilitySpec) { s.UserAuthorityVersion++ },
		"identifier epoch":   func(s *mfa.AdminMFARecoveryCapabilitySpec) { s.IdentifierAuthorityVersion++ },
		"credential epoch":   func(s *mfa.AdminMFARecoveryCapabilitySpec) { s.CredentialAuthorityVersion++ },
		"issued time":        func(s *mfa.AdminMFARecoveryCapabilitySpec) { s.IssuedAt = s.IssuedAt.Add(time.Second) },
		"expiry":             func(s *mfa.AdminMFARecoveryCapabilitySpec) { s.ExpiresAt = s.ExpiresAt.Add(-time.Second) },
	} {
		t.Run(name, func(t *testing.T) {
			changed := scope
			mutate(&changed)
			if !errors.Is(profile.Authorize(grant, changed, now), identity.ForbiddenError{}) {
				t.Fatal("cross-scope recovery capability accepted")
			}
		})
	}
	for _, mutate := range []func(*mfa.AdminMFARecoveryCapabilityProfileConfig){
		func(c *mfa.AdminMFARecoveryCapabilityProfileConfig) { c.Issuer = "https://other-issuer.test" },
		func(c *mfa.AdminMFARecoveryCapabilityProfileConfig) { c.Audience = "other-audience" },
	} {
		changed := config
		mutate(&changed)
		foreign, err := mfa.NewAdminMFARecoveryCapabilityProfile(changed)
		if err != nil || !errors.Is(foreign.Authorize(grant, scope, now), identity.ForbiddenError{}) {
			t.Fatal("different trusted issuer/audience profile accepted original grant")
		}
	}
}

func TestAdminMFARecoveryCapabilityProfileDeniesOtherSignedPurposesAndWidenedPayloads(t *testing.T) {
	config, scope := adminRecoveryCapabilityFixture()
	profile, err := mfa.NewAdminMFARecoveryCapabilityProfile(config)
	if err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(*capability.Payload){
		"sign-in":              func(p *capability.Payload) { p.Operation = "identity.password.signin" },
		"continuation":         func(p *capability.Payload) { p.Operation = "identity.mfa.complete" },
		"recovery code":        func(p *capability.Payload) { p.Operation = "identity.mfa.recovery-use" },
		"issue authority":      func(p *capability.Payload) { p.Operation = "identity.admin.mfa-recovery-issue" },
		"extra audience":       func(p *capability.Payload) { p.Audiences = append(p.Audiences, "other") },
		"extra caveat":         func(p *capability.Payload) { p.Caveats["extra"] = "invented" },
		"normal recovery path": func(p *capability.Payload) { p.Caveats["authentication.recovery_path"] = "email" },
		"reusable":             func(p *capability.Payload) { p.MaxUses = 0 },
		"bearer":               func(p *capability.Payload) { p.Subject = ""; p.Bearer = true },
		"root identity":        func(p *capability.Payload) { p.ID = "AAAAAAAAAAAAAAAAAAAACQ" },
		"activation":           func(p *capability.Payload) { p.NotBefore = p.NotBefore.Add(-time.Second) },
	} {
		t.Run(name, func(t *testing.T) {
			payload, err := profile.Payload(scope)
			if err != nil {
				t.Fatal(err)
			}
			mutate(&payload)
			now := scope.IssuedAt.Add(time.Second)
			grant := verifiedAdminRecoveryCapability(t, payload, now)
			if !errors.Is(profile.Authorize(grant, scope, now), identity.ForbiddenError{}) {
				t.Fatal("genuinely signed but widened/foreign profile accepted")
			}
		})
	}
}

func TestAdminMFARecoveryCapabilityProfileRetainsShortExclusiveOriginalLifetime(t *testing.T) {
	config, scope := adminRecoveryCapabilityFixture()
	profile, err := mfa.NewAdminMFARecoveryCapabilityProfile(config)
	if err != nil {
		t.Fatal(err)
	}
	payload, err := profile.Payload(scope)
	if err != nil {
		t.Fatal(err)
	}
	grant := verifiedAdminRecoveryCapability(t, payload, scope.IssuedAt.Add(time.Second))
	for _, now := range []time.Time{{}, scope.IssuedAt.Add(-time.Nanosecond), scope.ExpiresAt, scope.ExpiresAt.Add(time.Second)} {
		if !errors.Is(profile.Authorize(grant, scope, now), identity.ForbiddenError{}) {
			t.Fatal("original exclusive window was renewed or ignored")
		}
	}
	if !errors.Is(profile.Authorize(capability.Grant{}, scope, scope.IssuedAt), identity.ForbiddenError{}) {
		t.Fatal("unsigned zero grant admitted")
	}
	scope.ExpiresAt = scope.IssuedAt.Add(time.Second)
	if _, err := profile.Payload(scope); err != nil {
		t.Fatal("shorter explicit whole-second lifetime denied")
	}
	scope.IdentifierKind = identity.IdentifierPhone
	if _, err := profile.Payload(scope); err != nil {
		t.Fatal("explicit verified phone channel denied")
	}
}

func TestAdminMFARecoveryCapabilityProfileRejectsIncompleteScopeOrWidenedLifetime(t *testing.T) {
	config, scope := adminRecoveryCapabilityFixture()
	profile, err := mfa.NewAdminMFARecoveryCapabilityProfile(config)
	if err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(*mfa.AdminMFARecoveryCapabilitySpec){
		"tenant":             func(s *mfa.AdminMFARecoveryCapabilitySpec) { s.TenantID = "" },
		"target":             func(s *mfa.AdminMFARecoveryCapabilitySpec) { s.UserID = "" },
		"root identity":      func(s *mfa.AdminMFARecoveryCapabilitySpec) { s.CapabilityID = "" },
		"zero root":          func(s *mfa.AdminMFARecoveryCapabilitySpec) { s.CapabilityID = "AAAAAAAAAAAAAAAAAAAAAA" },
		"issue command":      func(s *mfa.AdminMFARecoveryCapabilitySpec) { s.IssueCommandID = "" },
		"reset command":      func(s *mfa.AdminMFARecoveryCapabilitySpec) { s.ResetCommandID = "" },
		"same command":       func(s *mfa.AdminMFARecoveryCapabilitySpec) { s.IssueCommandID = s.ResetCommandID },
		"unbumped factor":    func(s *mfa.AdminMFARecoveryCapabilitySpec) { s.ResetFactorAuthorityVersion = 1 },
		"cascade":            func(s *mfa.AdminMFARecoveryCapabilitySpec) { s.ResetCascadeID = "" },
		"cascade generation": func(s *mfa.AdminMFARecoveryCapabilitySpec) { s.ResetCascadeGeneration = 0 },
		"channel":            func(s *mfa.AdminMFARecoveryCapabilitySpec) { s.IdentifierKind = identity.IdentifierUsername },
		"identifier":         func(s *mfa.AdminMFARecoveryCapabilitySpec) { s.IdentifierID = "" },
		"identifier version": func(s *mfa.AdminMFARecoveryCapabilitySpec) { s.IdentifierVersion = 0 },
		"verification":       func(s *mfa.AdminMFARecoveryCapabilitySpec) { s.VerificationVersion = 0 },
		"user epoch":         func(s *mfa.AdminMFARecoveryCapabilitySpec) { s.UserAuthorityVersion = 0 },
		"identifier epoch":   func(s *mfa.AdminMFARecoveryCapabilitySpec) { s.IdentifierAuthorityVersion = 0 },
		"credential epoch":   func(s *mfa.AdminMFARecoveryCapabilitySpec) { s.CredentialAuthorityVersion = 0 },
		"zero issuance":      func(s *mfa.AdminMFARecoveryCapabilitySpec) { s.IssuedAt = time.Time{} },
		"zero expiry":        func(s *mfa.AdminMFARecoveryCapabilitySpec) { s.ExpiresAt = time.Time{} },
		"exact expiry":       func(s *mfa.AdminMFARecoveryCapabilitySpec) { s.ExpiresAt = s.IssuedAt },
		"wider TTL":          func(s *mfa.AdminMFARecoveryCapabilitySpec) { s.ExpiresAt = s.ExpiresAt.Add(time.Second) },
		"fraction":           func(s *mfa.AdminMFARecoveryCapabilitySpec) { s.IssuedAt = s.IssuedAt.Add(time.Nanosecond) },
		"noncanonical UTC": func(s *mfa.AdminMFARecoveryCapabilitySpec) {
			s.IssuedAt = s.IssuedAt.In(time.FixedZone("other-zero-offset", 0))
		},
	} {
		t.Run(name, func(t *testing.T) {
			changed := scope
			mutate(&changed)
			payload, err := profile.Payload(changed)
			var invalid identity.InvalidInputError
			if !errors.As(err, &invalid) || payload.ID != "" {
				t.Fatal("invalid original scope produced payload authority")
			}
		})
	}
}

func TestAdminMFARecoveryCapabilityProfileRejectsInvalidDeploymentAndImplicitDiagnostics(t *testing.T) {
	config, scope := adminRecoveryCapabilityFixture()
	for _, issuer := range []string{"", "http://identity.test", "https://user:pass@identity.test", "https://identity.test?", "https://identity.test#", "https://identity.test?secret=value", strings.Repeat("x", 257)} {
		changed := config
		changed.Issuer = issuer
		if _, err := mfa.NewAdminMFARecoveryCapabilityProfile(changed); err == nil {
			t.Fatal("invalid issuer accepted")
		}
	}
	for _, audience := range []string{"", "has space", "line\nbreak", strings.Repeat("x", 257)} {
		changed := config
		changed.Audience = audience
		if _, err := mfa.NewAdminMFARecoveryCapabilityProfile(changed); err == nil {
			t.Fatal("invalid exact audience accepted")
		}
	}
	profile, err := mfa.NewAdminMFARecoveryCapabilityProfile(config)
	if err != nil {
		t.Fatal(err)
	}
	if payload, err := (mfa.AdminMFARecoveryCapabilityProfile{}).Payload(scope); err == nil || payload.ID != "" {
		t.Fatal("zero profile produced authority")
	}
	for _, value := range []interface {
		MarshalText() ([]byte, error)
		LogValue() slog.Value
	}{config, scope, profile} {
		if data, err := json.Marshal(value); !errors.Is(err, identity.ForbiddenError{}) || len(data) != 0 {
			t.Fatal("implicit profile/scope JSON export permitted")
		}
		if data, err := value.MarshalText(); !errors.Is(err, identity.ForbiddenError{}) || len(data) != 0 {
			t.Fatal("implicit profile/scope text export permitted")
		}
		formatted := fmt.Sprintf("%v %+v %#v", value, value, value) + value.LogValue().String()
		for _, correlated := range []string{scope.CapabilityID, string(scope.IdentifierID), config.Issuer} {
			if strings.Contains(formatted, correlated) {
				t.Fatal("profile/scope diagnostics leaked correlated metadata")
			}
		}
	}
}
