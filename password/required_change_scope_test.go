package password

import (
	"crypto/sha256"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
)

func requiredChangeFixture() RequiredPasswordChangeSpec {
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	return RequiredPasswordChangeSpec{
		ID: "AQEBAQEBAQEBAQEBAQEBAQ", PrimaryCommandID: "AgICAgICAgICAgICAgICAg",
		Credential: identity.CredentialRef{TenantID: "tenant", UserID: "user", ID: "password", Kind: identity.CredentialPassword, Owner: "identity/password", Version: 7},
		Generation: 7, UserVersion: 11, UserAuthorityVersion: 2, CredentialAuthorityVersion: 4, IdentifierAuthorityVersion: 3,
		GlobalVersion: 1, TenantVersion: 2, AuthorizationVersion: 3,
		IdentifierID: "email", IdentifierVersion: 5, VerificationVersion: 6,
		SourcePreAuthID: "AwMDAwMDAwMDAwMDAwMDAw", OriginDigest: sha256.Sum256([]byte("test-origin-binding")), PolicyID: "password-policy", PolicyVersion: 1,
		IssuedAt: now, ExpiresAt: now.Add(5 * time.Minute),
	}
}

func TestRequiredPasswordChangeScopeRoundTripPreservesOriginalBinding(t *testing.T) {
	spec := requiredChangeFixture()
	scope, err := NewRequiredPasswordChangeScope(spec)
	if err != nil {
		t.Fatal(err)
	}
	payload, err := scope.CapabilityPayload("https://issuer.test", "identity-app")
	if err != nil {
		t.Fatal(err)
	}
	if payload.Operation != "identity.password.change" || payload.Bearer || payload.MaxUses != 1 || payload.Subject != string(spec.Credential.UserID) || payload.CorrelationID != string(spec.PrimaryCommandID) || payload.ID != string(spec.ID) {
		t.Fatal("required change acquired ordinary authentication or lost original identity")
	}
	decoded, err := RequiredPasswordChangeScopeFromPayload(payload, "https://issuer.test", "identity-app")
	if err != nil {
		t.Fatal(err)
	}
	got, err := decoded.Bindings()
	if err != nil || got != spec {
		t.Fatal("required change altered signed original scope")
	}
	for name, edit := range map[string]func(*RequiredPasswordChangeSpec){
		"zero generation":   func(s *RequiredPasswordChangeSpec) { s.Generation = 0 },
		"future generation": func(s *RequiredPasswordChangeSpec) { s.Generation = 8 },
		"nonpassword":       func(s *RequiredPasswordChangeSpec) { s.Credential.Kind = identity.CredentialPasskey },
		"foreign owner":     func(s *RequiredPasswordChangeSpec) { s.Credential.Owner = "identity/oauth" },
		"same command":      func(s *RequiredPasswordChangeSpec) { s.PrimaryCommandID = s.ID },
		"extended":          func(s *RequiredPasswordChangeSpec) { s.ExpiresAt = s.ExpiresAt.Add(time.Second) },
		"missing origin":    func(s *RequiredPasswordChangeSpec) { s.OriginDigest = [32]byte{} },
	} {
		t.Run(name, func(t *testing.T) {
			broken := spec
			edit(&broken)
			if _, err := NewRequiredPasswordChangeScope(broken); err == nil {
				t.Fatal("invalid required-change scope admitted")
			}
		})
	}
	for name, edit := range map[string]func(){
		"extra caveat":             func() { payload.Caveats["unbound"] = "value" },
		"foreign subject":          func() { payload.Subject = "foreign" },
		"other purpose":            func() { payload.Operation = "identity.password.reset-complete" },
		"ordinary bearer":          func() { payload.Bearer = true },
		"reusable":                 func() { payload.MaxUses = 2 },
		"different origin command": func() { payload.CorrelationID = string(spec.ID) },
	} {
		t.Run(name, func(t *testing.T) {
			payload, _ = scope.CapabilityPayload("https://issuer.test", "identity-app")
			edit()
			if _, err := RequiredPasswordChangeScopeFromPayload(payload, "https://issuer.test", "identity-app"); err == nil {
				t.Fatal("foreign signed payload interpreted as exact required change")
			}
		})
	}
}
