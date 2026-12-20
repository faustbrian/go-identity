package identity_test

import (
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
)

// These are pure eligibility predicates over data, not authenticated primary
// observations or proof/Work authority. Native consumer coverage remains needed.
func TestForcedPasswordGenerationDeniesOrdinaryCredentialAuthority(t *testing.T) {
	now := time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)
	ref := identity.CredentialRef{TenantID: "tenant", UserID: "target", ID: "password", Kind: identity.CredentialPassword, Owner: "identity/password", Version: 7}
	current := identity.CredentialAuthorityRecord{User: identity.User{TenantID: ref.TenantID, ID: ref.UserID, Status: identity.StatusActive, Version: 9}, AuthorityVersion: 11, Credential: ref, Enabled: true, ForcedChangeGeneration: 7, ForcedChangeCredentialID: ref.ID}
	before := current
	if err := identity.CheckCredentialAuthority(current, ref, 11, now); !errors.Is(err, identity.ErrCredentialAuthority) {
		t.Fatal("pending forced password granted ordinary credential eligibility")
	}
	if err := identity.CheckForcedPasswordChangeAuthority(current, ref, 11, 7, now); err != nil {
		t.Fatal("exact enabled pending generation lost change-only eligibility", err)
	}
	if err := identity.CheckPasswordRecoveryAuthority(current, ref, 11, true, now); err != nil {
		t.Fatal("existing exact recovery eligibility was conflated with ordinary authentication", err)
	}
	if current != before {
		t.Fatal("eligibility check mutated pending state")
	}
	current.ForcedChangeGeneration = 0
	current.ForcedChangeCredentialID = ""
	if err := identity.CheckCredentialAuthority(current, ref, 11, now); err != nil {
		t.Fatal("ordinary legacy credential eligibility changed", err)
	}
	if err := identity.CheckForcedPasswordChangeAuthority(current, ref, 11, 7, now); err == nil {
		t.Fatal("cleared generation remained eligible for old change-only proof")
	}
}

func TestForcedPasswordChangeEligibilityPreservesExactOriginalFences(t *testing.T) {
	now := time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)
	ref := identity.CredentialRef{TenantID: "tenant", UserID: "target", ID: "password", Kind: identity.CredentialPassword, Owner: "identity/password", Version: 7}
	base := identity.CredentialAuthorityRecord{User: identity.User{TenantID: ref.TenantID, ID: ref.UserID, Status: identity.StatusActive, Version: 9}, AuthorityVersion: 11, Credential: ref, Enabled: true, ForcedChangeGeneration: 7, ForcedChangeCredentialID: ref.ID}
	for _, tc := range []struct {
		name string
		edit func(*identity.CredentialAuthorityRecord, *identity.CredentialRef, *uint64, *uint64)
	}{
		{"zero generation", func(_ *identity.CredentialAuthorityRecord, _ *identity.CredentialRef, _ *uint64, g *uint64) { *g = 0 }},
		{"stale generation", func(_ *identity.CredentialAuthorityRecord, _ *identity.CredentialRef, _ *uint64, g *uint64) { *g = 6 }},
		{"different current generation", func(c *identity.CredentialAuthorityRecord, _ *identity.CredentialRef, _ *uint64, _ *uint64) {
			c.ForcedChangeGeneration = 6
		}},
		{"foreign tenant", func(c *identity.CredentialAuthorityRecord, _ *identity.CredentialRef, _ *uint64, _ *uint64) {
			c.User.TenantID = "other"
		}},
		{"foreign target", func(c *identity.CredentialAuthorityRecord, _ *identity.CredentialRef, _ *uint64, _ *uint64) {
			c.User.ID = "other"
		}},
		{"stale credential", func(_ *identity.CredentialAuthorityRecord, c *identity.CredentialRef, _ *uint64, _ *uint64) {
			c.Version--
		}},
		{"stale authority", func(_ *identity.CredentialAuthorityRecord, _ *identity.CredentialRef, a *uint64, _ *uint64) { *a = 10 }},
		{"disabled", func(c *identity.CredentialAuthorityRecord, _ *identity.CredentialRef, _ *uint64, _ *uint64) {
			c.Enabled = false
		}},
		{"blocked", func(c *identity.CredentialAuthorityRecord, _ *identity.CredentialRef, _ *uint64, _ *uint64) {
			c.User.Status = identity.StatusBanned
		}},
		{"expired", func(c *identity.CredentialAuthorityRecord, _ *identity.CredentialRef, _ *uint64, _ *uint64) {
			c.ExpiresAt = now
		}},
		{"other credential kind", func(c *identity.CredentialAuthorityRecord, e *identity.CredentialRef, _ *uint64, _ *uint64) {
			c.Credential.Kind, c.Credential.Owner = identity.CredentialPasskey, "passkey"
			*e = c.Credential
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, e, a, g := base, ref, uint64(11), uint64(7)
			tc.edit(&c, &e, &a, &g)
			if err := identity.CheckForcedPasswordChangeAuthority(c, e, a, g, now); !errors.Is(err, identity.ErrCredentialAuthority) {
				t.Fatal("invalid change-only predecessor accepted")
			}
		})
	}
}

func TestForcedPasswordGenerationSurvivesCredentialCompromiseUntilRecovery(t *testing.T) {
	now := time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)
	// The native compromise owner advances the reference version and disables
	// it without replacing the administrator-created password generation.
	ref := identity.CredentialRef{TenantID: "tenant", UserID: "target", ID: "password", Kind: identity.CredentialPassword, Owner: "identity/password", Version: 8}
	current := identity.CredentialAuthorityRecord{User: identity.User{TenantID: ref.TenantID, ID: ref.UserID, Status: identity.StatusActive, Version: 10}, AuthorityVersion: 12, Credential: ref, Enabled: false, ForcedChangeGeneration: 7, ForcedChangeCredentialID: ref.ID}
	if err := identity.CheckPasswordRecoveryAuthority(current, ref, 12, false, now); err != nil {
		t.Fatal("existing exact disabled-password recovery lost retained generation", err)
	}
	if err := identity.CheckCredentialAuthority(current, ref, 12, now); err == nil {
		t.Fatal("disabled pending credential acquired ordinary eligibility")
	}
	if err := identity.CheckForcedPasswordChangeAuthority(current, ref, 12, 7, now); err == nil {
		t.Fatal("disabled pending credential acquired password-change eligibility")
	}
	current.ForcedChangeGeneration = 9
	if err := identity.CheckPasswordRecoveryAuthority(current, ref, 12, false, now); err == nil {
		t.Fatal("future uncreated generation accepted")
	}
}

func TestForcedPasswordRequirementDeniesOtherCredentialMethods(t *testing.T) {
	now := time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)
	for _, selected := range []struct {
		kind  identity.CredentialKind
		owner string
	}{{identity.CredentialProvider, "identity/oauth"}, {identity.CredentialProvider, "sso"}, {identity.CredentialPasskey, "passkey"}, {identity.CredentialPasskey, "webauthn"}, {identity.CredentialAPIKey, "identity/apikey"}} {
		ref := identity.CredentialRef{TenantID: "tenant", UserID: "target", ID: "different-credential", Kind: selected.kind, Owner: selected.owner, Version: 1}
		current := identity.CredentialAuthorityRecord{User: identity.User{TenantID: ref.TenantID, ID: ref.UserID, Status: identity.StatusActive, Version: 9}, AuthorityVersion: 11, Credential: ref, Enabled: true, ForcedChangeGeneration: 7, ForcedChangeCredentialID: "password"}
		if err := identity.CheckCredentialAuthority(current, ref, 11, now); err == nil {
			t.Fatal("another ordinary method bypassed required password change")
		}
		if err := identity.CheckForcedPasswordChangeAuthority(current, ref, 11, 7, now); err == nil {
			t.Fatal("another credential became a password-change proof")
		}
		current.ForcedChangeCredentialID, current.ForcedChangeGeneration = "", 0
		if err := identity.CheckCredentialAuthority(current, ref, 11, now); err != nil {
			t.Fatal("zero marker changed existing method eligibility", err)
		}
	}
}
