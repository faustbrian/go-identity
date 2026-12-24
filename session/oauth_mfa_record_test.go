package session

import (
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v3"
	identity "github.com/faustbrian/go-identity"
)

// Trusted-storage projection tests, not authentication proof: the native
// completion must prove the original OAuth signin output and the factor.
func oauthMFARecordFixture(t *testing.T) (SessionSpec, MFAAuthentication) {
	t.Helper()
	spec, factor := passwordMFARecordFixture(t)
	spec.Authentication.CredentialID = "oauth-credential"
	spec.Authentication.Proof.Method = "oauth"
	spec.Authentication.Proof.Purpose = OAuthMFAPrimaryPurpose
	return spec, factor
}

func TestOAuthMFARecordRetainsTheFactorAndOriginalFreshness(t *testing.T) {
	spec, factor := oauthMFARecordFixture(t)
	record, err := NewSessionWithOAuthMFA(spec, factor)
	if err != nil {
		t.Fatal("completed factor with retained OAuth primary rejected", err)
	}
	got, err := record.Bindings()
	if err != nil || got.Authentication != spec.Authentication || got.Authority != spec.Authority || record.MFAAuthentication() != factor {
		t.Fatal("original OAuth primary, authority or factor lost", err)
	}
	lifetime, err := record.Lifetime(spec.Authentication.Proof.IssuedAt.Add(15 * time.Minute))
	if err != nil || lifetime.Fresh {
		t.Fatal("factor completion renewed primary freshness", err)
	}
	rebuilt, err := rebuildSession(spec, record, CSRFState{})
	if err != nil || rebuilt.MFAAuthentication() != factor {
		t.Fatal("reconstruction lost the completed factor", err)
	}
	if _, err := NewSessionWithPasswordMFA(spec, factor); err == nil {
		t.Fatal("OAuth primary entered password reconstruction")
	}
	if _, err := NewSessionWithPasskeyMFA(spec, factor); err == nil {
		t.Fatal("OAuth primary entered passkey reconstruction")
	}
	if _, err := NewSession(spec); err == nil {
		t.Fatal("non-final OAuth primary reconstructed without its factor")
	}
	state, err := NewCSRFState(CSRFStateSpec{Binding: CSRFBinding{TenantID: spec.TenantID, SessionID: spec.SessionID, SessionVersion: spec.Version}, KeyVersion: 1, Digest: [32]byte{1}})
	if err != nil {
		t.Fatal(err)
	}
	withCSRF, err := NewSessionWithOAuthMFAAndCSRF(spec, factor, state)
	if err != nil || withCSRF.CSRFState() != state || withCSRF.MFAAuthentication() != factor {
		t.Fatal("synchronizer or factor lost", err)
	}
	if err := validateMFAIssuanceAt(record, spec.IssuedAt); err != nil {
		t.Fatal("valid prospective OAuth-MFA issuance denied", err)
	}
	if err := validateMFAIssuanceAt(record, spec.Authentication.Proof.ExpiresAt); err == nil {
		t.Fatal("expired original primary admitted")
	}
}

func TestOAuthMFARecordAcceptsEverySupportedFactor(t *testing.T) {
	for _, method := range []string{"totp", "otp", "recovery-code", "security-key"} {
		t.Run(method, func(t *testing.T) {
			spec, factor := oauthMFARecordFixture(t)
			metadata, _ := factor.Bindings()
			metadata.Method = method
			if method == "recovery-code" {
				metadata.RecoverySetID, metadata.RecoverySetVersion = "BwcHBwcHBwcHBwcHBwcHBw", 1
			}
			changed, err := NewMFAAuthentication(metadata)
			if err != nil {
				t.Fatal("factor fixture", method, err)
			}
			if _, err := NewSessionWithOAuthMFA(spec, changed); err != nil {
				t.Fatal("supported factor refused after an OAuth primary", err)
			}
		})
	}
}

func TestOAuthMFARecordRejectsSubstitutionAndAuthorityLoss(t *testing.T) {
	for name, change := range map[string]func(*SessionSpec, *MFAAuthenticationSpec){
		"ordinary signin": func(s *SessionSpec, _ *MFAAuthenticationSpec) { s.Authentication.Proof.Purpose = "session-issue" },
		"password purpose": func(s *SessionSpec, _ *MFAAuthenticationSpec) {
			s.Authentication.Proof.Purpose = PasswordMFAPrimaryPurpose
		},
		"passkey purpose": func(s *SessionSpec, _ *MFAAuthenticationSpec) {
			s.Authentication.Proof.Purpose = PasskeyMFAPrimaryPurpose
		},
		"password relabel": func(s *SessionSpec, _ *MFAAuthenticationSpec) { s.Authentication.Proof.Method = "password" },
		"MFA assurance relabel": func(s *SessionSpec, _ *MFAAuthenticationSpec) {
			s.Authentication.Proof.Assurance = auth.AssuranceMultiFactor
		},
		"foreign primary":  func(_ *SessionSpec, m *MFAAuthenticationSpec) { m.PrimaryCommandID = "BwcHBwcHBwcHBwcHBwcHBw" },
		"expiry extension": func(_ *SessionSpec, m *MFAAuthenticationSpec) { m.ValidUntil = m.ValidUntil.Add(time.Second) },
		"factor before primary": func(s *SessionSpec, m *MFAAuthenticationSpec) {
			s.Authentication.Proof.IssuedAt = m.VerifiedAt.Add(identity.MaximumStampLead + time.Second)
		},
		"factor epoch substitution": func(_ *SessionSpec, m *MFAAuthenticationSpec) { m.FactorAuthorityVersion++ },
		"remember upgrade":          func(_ *SessionSpec, m *MFAAuthenticationSpec) { m.Remember.Choice = PersistentSession },
		"passkey epoch": func(s *SessionSpec, _ *MFAAuthenticationSpec) {
			a, _ := s.Authority.Bindings()
			a.Passkey = OptionalAuthorityBinding{Present: true, Binding: AuthorityBinding{ScopeKey: "passkey", Version: 1}}
			s.Authority, _ = NewAuthoritySnapshot(a)
		},
		"organization substitution": func(s *SessionSpec, _ *MFAAuthenticationSpec) {
			a, _ := s.Authority.Bindings()
			a.Organization = OptionalAuthorityBinding{Present: true, Binding: AuthorityBinding{ScopeKey: "organization", Version: 1}}
			s.Authority, _ = NewAuthoritySnapshot(a)
		},
	} {
		t.Run(name, func(t *testing.T) {
			spec, factor := oauthMFARecordFixture(t)
			metadata, _ := factor.Bindings()
			change(&spec, &metadata)
			factor, err := NewMFAAuthentication(metadata)
			if err != nil {
				t.Fatal("invalid denial fixture", err)
			}
			if _, err := NewSessionWithOAuthMFA(spec, factor); err == nil {
				t.Fatal("substituted completed primary admitted")
			}
		})
	}
}
