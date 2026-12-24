package postgres

import (
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	authority "github.com/faustbrian/go-authorization/v3/postgres"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
)

func oauthMFAEffectProfile() IdentifierAdmissionConfig {
	// #nosec G101 -- credential kind and owner labels, not credentials.
	return IdentifierAdmissionConfig{GlobalAuthorityID: "global", PolicyNamespace: "users", Audience: "identity", AuthenticationMethod: "oauth", CredentialKind: identity.CredentialProvider, CredentialOwner: "identity/oauth"}
}

func TestOAuthMFACompletionEffectsSelectOnlyTheOAuthProfile(t *testing.T) {
	c := Config{Schema: "sessions", MaximumDuration: time.Second}
	p := oauthMFAEffectProfile()
	if _, err := NewMFAOAuthTOTPCompletionEffect(c, p); err != nil {
		t.Fatal("OAuth TOTP effect refused", err)
	}
	if _, err := NewMFAOAuthOTPCompletionEffect(c, p); err != nil {
		t.Fatal("OAuth OTP effect refused", err)
	}
	if _, err := NewMFAOAuthRecoveryCompletionEffect(c, p); err != nil {
		t.Fatal("OAuth recovery effect refused", err)
	}
	for name, change := range map[string]func(*IdentifierAdmissionConfig){
		"password method": func(p *IdentifierAdmissionConfig) { p.AuthenticationMethod = "password" },
		"password kind":   func(p *IdentifierAdmissionConfig) { p.CredentialKind = identity.CredentialPassword },
		"foreign owner":   func(p *IdentifierAdmissionConfig) { p.CredentialOwner = "identity/password" },
		"no audience":     func(p *IdentifierAdmissionConfig) { p.Audience = "" },
	} {
		bad := oauthMFAEffectProfile()
		change(&bad)
		if _, err := NewMFAOAuthTOTPCompletionEffect(c, bad); err == nil {
			t.Fatal(name, "accepted")
		}
	}
	if _, err := NewMFAOAuthTOTPCompletionEffect(Config{Schema: "bad schema", MaximumDuration: time.Second}, p); err == nil {
		t.Fatal("invalid schema accepted")
	}
}

func TestOAuthMFACompletionEffectCompletesOnlyOAuthOrigins(t *testing.T) {
	c := Config{Schema: "sessions", MaximumDuration: time.Second}
	oauth, err := NewMFAOAuthTOTPCompletionEffect(c, oauthMFAEffectProfile())
	if err != nil {
		t.Fatal(err)
	}
	password, err := NewMFAPasswordTOTPCompletionEffect(c, IdentifierAdmissionConfig{GlobalAuthorityID: "global", PolicyNamespace: "users", Audience: "identity", AuthenticationMethod: "password", CredentialKind: identity.CredentialPassword, CredentialOwner: "identity/password"})
	if err != nil {
		t.Fatal(err)
	}
	const signin identity.CommandID = "AQEBAQEBAQEBAQEBAQEBAQ"
	origin := mfa.ContinuationSpec{OAuthCommandID: signin}
	for _, method := range []string{"totp", "otp", "recovery-code"} {
		if !oauth.originSelected(origin, signin, method) {
			t.Fatal("OAuth effect refused its own origin", method)
		}
	}
	if oauth.originSelected(origin, "AgICAgICAgICAgICAgICAg", "totp") {
		t.Fatal("OAuth effect accepted a factor bound to another primary")
	}
	if oauth.originSelected(mfa.ContinuationSpec{}, signin, "totp") {
		t.Fatal("OAuth effect completed a password-origin continuation")
	}
	if password.originSelected(origin, signin, "totp") {
		t.Fatal("password effect completed an OAuth-origin continuation")
	}
	if oauth.originSelected(mfa.ContinuationSpec{OAuthCommandID: signin, PasskeyCommandID: signin}, signin, "totp") {
		t.Fatal("OAuth effect accepted a mixed passkey origin")
	}
}

func TestOAuthMFASessionAdmissionRequiresTheOAuthPrimary(t *testing.T) {
	_, record := oauthMFAProjectionFixture(t, false, "totp")
	s, _ := record.Bindings()
	m, _ := record.MFAAuthentication().Bindings()
	a, _ := s.Authority.Bindings()
	key, err := mfapg.FactorAuthorityKey(s.TenantID, s.UserID)
	if err != nil {
		t.Fatal(err)
	}
	a.Factor = session.OptionalAuthorityBinding{Present: true, Binding: session.AuthorityBinding{ScopeKey: key, Version: m.FactorAuthorityVersion}}
	// Bind every authority dimension to the OAuth profile under test.
	p := oauthMFAEffectProfile()
	p.Audience = s.Audience
	keys, err := kernel.KernelAuthorityKeys(kernel.DirectoryAuthorityQuery{GlobalAuthorityID: p.GlobalAuthorityID, TenantID: s.TenantID}, s.UserID)
	if err != nil {
		t.Fatal(err)
	}
	sessionKeys, err := SessionAuthorityKeys(s.TenantID, s.UserID, s.FamilyID, s.SessionID)
	if err != nil {
		t.Fatal(err)
	}
	policyKey, err := authority.AuthorityScope{TenantID: authorization.TenantID(s.TenantID), PolicyNamespace: p.PolicyNamespace, SubjectID: authorization.SubjectID(s.UserID)}.Key()
	if err != nil {
		t.Fatal(err)
	}
	a.Global.ScopeKey, a.Tenant.ScopeKey, a.User.ScopeKey, a.Identifier.ScopeKey, a.Credential.ScopeKey = keys.Global, keys.Tenant, keys.User, keys.Identifier, keys.Credential
	a.SessionFamily.ScopeKey, a.Session.ScopeKey, a.Authorization.ScopeKey = sessionKeys.Family, sessionKeys.Session, policyKey
	s.Authority, err = session.NewAuthoritySnapshot(a)
	if err != nil {
		t.Fatal(err)
	}
	record, err = session.NewSessionWithOAuthMFA(s, record.MFAAuthentication())
	if err != nil {
		t.Fatal(err)
	}
	b := identity.CommandBinding{TenantID: s.TenantID, UserID: s.UserID, ActorID: identity.ActorID(s.UserID), ActorKind: authorization.SubjectUser}
	if _, credential, _, err := oauthMFASessionAdmission(p, record, b); err != nil || credential.Credential.Kind != identity.CredentialProvider || credential.Credential.Owner != "identity/oauth" {
		t.Fatal("OAuth MFA session admission refused its own record", err)
	}
	password := p
	password.AuthenticationMethod, password.CredentialKind, password.CredentialOwner = "password", identity.CredentialPassword, "identity/password"
	if _, _, _, err := oauthMFASessionAdmission(password, record, b); err == nil {
		t.Fatal("password profile admitted an OAuth MFA session")
	}
	_, passwordRecord := mfaCompletionMappingProfile(t, false, true)
	if _, _, _, err := oauthMFASessionAdmission(p, passwordRecord, b); err == nil {
		t.Fatal("OAuth admission accepted a password MFA session")
	}
}

func TestOAuthMFACommitCheckBelongsToTheOAuthSelection(t *testing.T) {
	c := Config{Schema: "sessions", MaximumDuration: time.Second}
	password, err := NewMFAPasswordTOTPCompletionEffect(c, IdentifierAdmissionConfig{GlobalAuthorityID: "global", PolicyNamespace: "users", Audience: "identity", AuthenticationMethod: "password", CredentialKind: identity.CredentialPassword, CredentialOwner: "identity/password"})
	if err != nil {
		t.Fatal(err)
	}
	//glippy:ignore nil-flow -- this test proves an absent owner and Work are refused.
	if err := password.Check(t.Context(), kernel.Work{}, nil, identity.Command{}); err == nil {
		t.Fatal("a password selection ran the OAuth commit check")
	}
	oauth, err := NewMFAOAuthTOTPCompletionEffect(c, oauthMFAEffectProfile())
	if err != nil {
		t.Fatal(err)
	}
	//glippy:ignore nil-flow -- this test proves an absent owner and Work are refused.
	if err := oauth.Check(t.Context(), kernel.Work{}, nil, identity.Command{}); err == nil {
		t.Fatal("the OAuth commit check passed without its Work")
	}
	otp, _ := NewMFAOAuthOTPCompletionEffect(c, oauthMFAEffectProfile())
	recovery, _ := NewMFAOAuthRecoveryCompletionEffect(c, oauthMFAEffectProfile())
	//glippy:ignore nil-flow -- this test proves an absent owner and Work are refused.
	if otp.Check(t.Context(), kernel.Work{}, nil, identity.Command{}) == nil || recovery.Check(t.Context(), kernel.Work{}, nil, identity.Command{}) == nil {
		t.Fatal("the OTP or recovery commit check passed without its Work")
	}
}
