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
	if _, err := NewMFAOAuthSecurityKeyCompletionEffect(c, p); err != nil {
		t.Fatal("OAuth security-key effect refused", err)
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
		if _, err := NewMFAOAuthSecurityKeyCompletionEffect(c, bad); err == nil {
			t.Fatal(name, "accepted by the security-key effect")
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
	for _, method := range []string{"totp", "otp", "recovery-code", "security-key"} {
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
	record, p, b := oauthMFAAdmittedRecord(t)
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

// oauthMFAAdmittedRecord is an OAuth MFA session whose authority dimensions
// are bound to the OAuth test profile.
func oauthMFAAdmittedRecord(t *testing.T) (session.Session, IdentifierAdmissionConfig, identity.CommandBinding) {
	t.Helper()
	_, record := oauthMFAProjectionFixture(t, false, "totp")
	s, _ := record.Bindings()
	m, _ := record.MFAAuthentication().Bindings()
	a, _ := s.Authority.Bindings()
	key, err := mfapg.FactorAuthorityKey(s.TenantID, s.UserID)
	if err != nil {
		t.Fatal(err)
	}
	a.Factor = session.OptionalAuthorityBinding{Present: true, Binding: session.AuthorityBinding{ScopeKey: key, Version: m.FactorAuthorityVersion}}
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
	return record, p, identity.CommandBinding{TenantID: s.TenantID, UserID: s.UserID, ActorID: identity.ActorID(s.UserID), ActorKind: authorization.SubjectUser}
}

func TestOAuthMFARevocationRequiresTheExplicitSelection(t *testing.T) {
	record, p, b := oauthMFAAdmittedRecord(t)
	plain := &Repository{revokeAdmission: &SingleFactorSessionAdmissionConfig{OAuth: &p}}
	if _, err := plain.revokeRecordAdmission(record, b); err == nil {
		t.Fatal("single-factor OAuth revocation admitted an OAuth MFA session")
	}
	selected := &Repository{revokeAdmission: &SingleFactorSessionAdmissionConfig{OAuth: &p, OAuthMFA: true}}
	a, err := selected.revokeRecordAdmission(record, b)
	if err != nil || !a.oauth || a.factor == nil || a.credential == nil || a.credential.Credential.Kind != identity.CredentialProvider {
		t.Fatal("OAuth MFA revocation refused or lost its factor fence", err)
	}
	password := &Repository{revokeMFAPassword: &IdentifierAdmissionConfig{GlobalAuthorityID: p.GlobalAuthorityID, PolicyNamespace: p.PolicyNamespace, Audience: p.Audience, AuthenticationMethod: "password", CredentialKind: identity.CredentialPassword, CredentialOwner: "identity/password"}}
	if _, err := password.revokeRecordAdmission(record, b); err == nil {
		t.Fatal("password MFA revocation admitted an OAuth MFA session")
	}
}

func TestOAuthMFASessionReadingRequiresOAuth(t *testing.T) {
	p := oauthMFAEffectProfile()
	if _, _, err := singleFactorAdmission(SingleFactorSessionAdmissionConfig{OAuthMFA: true}); err == nil {
		t.Fatal("OAuth MFA reading selected without the OAuth profile")
	}
	_, plain, err := singleFactorAdmission(SingleFactorSessionAdmissionConfig{OAuth: &p})
	if err != nil {
		t.Fatal(err)
	}
	_, withMFA, err := singleFactorAdmission(SingleFactorSessionAdmissionConfig{OAuth: &p, OAuthMFA: true})
	if err != nil || withMFA == plain {
		t.Fatal("OAuth MFA reading shares the single-factor cache profile", err)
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
	key, err := NewMFAOAuthSecurityKeyCompletionEffect(c, oauthMFAEffectProfile())
	if err != nil {
		t.Fatal(err)
	}
	//glippy:ignore nil-flow -- this test proves an absent owner and Work are refused.
	if key.Check(t.Context(), kernel.Work{}, nil, identity.Command{}) == nil {
		t.Fatal("the OAuth security-key commit check passed without its Work")
	}
	passwordKey, err := NewMFAPasswordSecurityKeyCompletionEffect(c, IdentifierAdmissionConfig{GlobalAuthorityID: "global", PolicyNamespace: "users", Audience: "identity", AuthenticationMethod: "password", CredentialKind: identity.CredentialPassword, CredentialOwner: "identity/password"})
	if err != nil {
		t.Fatal(err)
	}
	//glippy:ignore nil-flow -- this test proves a password selection has no OAuth check.
	if passwordKey.Check(t.Context(), kernel.Work{}, nil, identity.Command{}) == nil || passwordKey.native.oauth != nil {
		t.Fatal("a password security-key selection ran the OAuth commit check")
	}
	if key.native.oauth == nil {
		t.Fatal("the OAuth security-key selection lost its OAuth fences")
	}
}

func TestOAuthMFAReaderDispatch(t *testing.T) {
	_, record := oauthMFAProjectionFixture(t, false, "totp")
	spec, _ := record.Bindings()
	unselected := &primarySessionReader{}
	if reader, handled := unselected.selectOAuthMFAReader(spec); !handled || reader != nil {
		t.Fatal("an OAuth MFA session without the OAuth MFA reader was not denied")
	}
	selected := &primarySessionReader{mfaOAuthReader: &primarySessionReader{mfaOAuth: true}}
	if reader, handled := selected.selectOAuthMFAReader(spec); !handled || reader != selected.mfaOAuthReader {
		t.Fatal("an OAuth MFA session did not reach the OAuth MFA reader")
	}
	_, password := mfaCompletionMappingProfile(t, false, true)
	passwordSpec, _ := password.Bindings()
	if reader, handled := selected.selectOAuthMFAReader(passwordSpec); handled || reader != nil {
		t.Fatal("a password MFA session was routed to the OAuth MFA reader")
	}
}

func TestOAuthLogoutSpecAdmitsOnlyMatchingPurposes(t *testing.T) {
	_, record := oauthMFAProjectionFixture(t, true, "totp")
	if _, err := oauthLogoutOriginalSpec(record); err != nil {
		t.Fatal("an OAuth MFA session with CSRF was refused by the logout spec", err)
	}
	s, _ := record.Bindings()
	s.Authentication.Proof.Purpose = "session-issue"
	if relabeled, err := session.NewSessionWithOAuthMFAAndCSRF(s, record.MFAAuthentication(), record.CSRFState()); err == nil {
		if _, err := oauthLogoutOriginalSpec(relabeled); err == nil {
			t.Fatal("an MFA session with the single-factor purpose was admitted")
		}
	}
	_, password := mfaCompletionMappingProfile(t, true, true)
	if _, err := oauthLogoutOriginalSpec(password); err == nil {
		t.Fatal("a password MFA session was admitted to OAuth logout")
	}
	c := Config{Schema: "sessions", MaximumDuration: time.Second}
	plain, err := NewOAuthLogoutEffect(c, oauthMFAEffectProfile())
	if err != nil || plain.native.revokeAdmission.OAuthMFA {
		t.Fatal("the single-factor logout effect selected OAuth MFA", err)
	}
	withMFA, err := NewOAuthLogoutEffectWithMFA(c, oauthMFAEffectProfile())
	if err != nil || !withMFA.native.revokeAdmission.OAuthMFA || withMFA.native.revokeAdmission.OAuth == nil {
		t.Fatal("the MFA logout effect did not select OAuth MFA", err)
	}
}
