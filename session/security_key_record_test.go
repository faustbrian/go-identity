package session_test

import (
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

func securityKeyMFASession(t *testing.T) (session.SessionSpec, session.MFAAuthenticationSpec) {
	t.Helper()
	spec, primary, factor := mfaMagicLinkSession(t)
	original, _ := primary.Bindings()
	spec.Authentication = sessionSpec(t).Authentication
	spec.Authentication.Proof.Purpose = session.PasswordMFAPrimaryPurpose
	spec.Authentication.Proof.ID = auth.ProofID(factor.PrimaryCommandID)
	spec.Authentication.Proof.IssuedAt = original.AuthenticatedAt
	spec.Authentication.Proof.ExpiresAt = original.ValidUntil
	factor.Method = "security-key"
	return spec, factor
}

func TestSecurityKeyMFARecordRetainsPasswordFactorAndRemember(t *testing.T) {
	spec, provenance := securityKeyMFASession(t)
	factor, err := session.NewMFAAuthentication(provenance)
	if err != nil {
		t.Fatal("selected enrolled security-key metadata rejected", err)
	}
	record, err := session.NewSessionWithPasswordMFA(spec, factor)
	if err != nil {
		t.Fatal("password plus independent security-key record rejected", err)
	}
	got, _ := record.Bindings()
	retained, _ := record.MFAAuthentication().Bindings()
	remember, _ := got.Remember.Bindings()
	if got.Authentication != spec.Authentication || retained != provenance || remember != provenance.Remember {
		t.Fatal("security-key completion replaced primary, enrollment, continuation or remember")
	}
	policy, _ := spec.Remember.Bindings()
	lifetime, err := record.Lifetime(spec.Authentication.Proof.IssuedAt.Add(policy.FreshFor))
	if err != nil || lifetime.Fresh {
		t.Fatal("security-key completion renewed original password freshness", err)
	}
	changed := spec
	p := provenance.Remember
	p.Choice = session.PersistentSession
	changed.Remember, _ = session.NewRememberPolicy(p)
	if _, err = session.NewSessionWithPasswordMFA(changed, factor); err == nil {
		t.Fatal("security-key completion changed the original remember choice")
	}
	changed = spec
	changed.IssuedAt, changed.LastActivityAt = provenance.ValidUntil, provenance.ValidUntil
	if _, err = session.NewSessionWithPasswordMFA(changed, factor); err == nil {
		t.Fatal("expired continuation became a usable session")
	}
}

func TestSecurityKeyMFARecordDoesNotEnableOtherPrimaryOrRecoveryProfiles(t *testing.T) {
	spec, provenance := securityKeyMFASession(t)
	factor, err := session.NewMFAAuthentication(provenance)
	if err != nil {
		t.Fatal("selected security-key metadata rejected", err)
	}
	magic, primary, _ := mfaMagicLinkSession(t)
	if _, err = session.NewSessionWithMagicLinkMFA(magic, primary, factor); err == nil {
		t.Fatal("password/security-key selection enabled magic-link primary")
	}
	vector, _ := spec.Authority.Bindings()
	vector.Passkey = session.OptionalAuthorityBinding{Present: true, Binding: session.AuthorityBinding{ScopeKey: "passkey/user", Version: 1}}
	spec.Authority, _ = session.NewAuthoritySnapshot(vector)
	spec.Authentication.Proof.Method = "passkey"
	spec.Authentication.Proof.Purpose = session.PasskeyMFAPrimaryPurpose
	spec.Authentication.Proof.Assurance = auth.AssurancePhishingResistant
	if _, err = session.NewSessionWithPasskeyMFA(spec, factor); err == nil {
		t.Fatal("password/security-key selection enabled primary passkey")
	}
	provenance.RecoverySetID, provenance.RecoverySetVersion = "BwcHBwcHBwcHBwcHBwcHBw", 1
	if _, err = session.NewMFAAuthentication(provenance); err == nil {
		t.Fatal("security-key metadata accepted recovery-code custody")
	}
	provenance.RecoverySetID, provenance.RecoverySetVersion = "", 0
	provenance.ValidUntil = provenance.VerifiedAt.Add(5*time.Minute + identity.MaximumStampLead + time.Second)
	if _, err = session.NewMFAAuthentication(provenance); err == nil {
		t.Fatal("security-key completion renewed continuation lifetime")
	}
}
