package postgres

import (
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
)

// The effect is selected only for the identity/oauth provider-credential
// profile, and its fields only for an oauth session-issue session.
func TestOAuthLogoutEffectSelectionAndFields(t *testing.T) {
	profile := IdentifierAdmissionConfig{GlobalAuthorityID: "deployment-a", PolicyNamespace: "users", Audience: "service-a", AuthenticationMethod: "oauth", CredentialKind: identity.CredentialProvider, CredentialOwner: "identity/oauth"}
	config := Config{Schema: "session_store", MaximumDuration: time.Second}
	if e, err := NewOAuthLogoutEffect(config, profile); err != nil || e == nil {
		t.Fatal("canonical oauth logout effect refused", err)
	}
	for name, mutate := range map[string]func(*IdentifierAdmissionConfig, *Config){
		"password method":     func(p *IdentifierAdmissionConfig, _ *Config) { p.AuthenticationMethod = "password" },
		"enterprise owner":    func(p *IdentifierAdmissionConfig, _ *Config) { p.CredentialOwner = "sso" },
		"password credential": func(p *IdentifierAdmissionConfig, _ *Config) { p.CredentialKind = identity.CredentialPassword },
		"invalid schema":      func(_ *IdentifierAdmissionConfig, c *Config) { c.Schema = "bad schema" },
		"unbounded duration":  func(_ *IdentifierAdmissionConfig, c *Config) { c.MaximumDuration = time.Hour },
		"missing namespace":   func(p *IdentifierAdmissionConfig, _ *Config) { p.PolicyNamespace = "" },
	} {
		p, c := profile, config
		mutate(&p, &c)
		if e, err := NewOAuthLogoutEffect(c, p); !errors.Is(err, session.ErrInvalidSessionCommand) || e != nil {
			t.Fatal("invalid oauth logout effect selected", name, err)
		}
	}
	var none *OAuthLogoutEffect
	if _, err := none.Apply(t.Context(), kernel.Work{}, nil, identity.Command{}, session.CSRFToken{}, session.CSRFKey{}); err == nil {
		t.Fatal("nil effect applied")
	}
	// A session not issued by an identity/oauth sign-in cannot be frozen.
	if fields, err := OAuthLogoutFields(testSession(t), time.Now().UTC().Truncate(time.Microsecond)); err == nil || fields != nil {
		t.Fatal("non-oauth session frozen for oauth logout", err)
	}
}

// An OAuth session can carry neither completed MFA nor a credential
// continuation: the session owner refuses to construct one, and the logout
// freeze refuses the MFA-completed and continued records it does construct.
func TestOAuthLogoutFieldsRefuseMFAAndContinuedSessions(t *testing.T) {
	_, record, _ := oauthSigninEffectFixture(t)
	record = withCSRFState(t, record, 9)
	spec, _ := record.Bindings()
	until := spec.LastActivityAt.Add(time.Second).Truncate(time.Microsecond)
	// The genuine single-factor OAuth record freezes, so the refusals below
	// are about MFA and continuation alone.
	if fields, err := OAuthLogoutFields(record, until); err != nil || len(fields) == 0 {
		t.Fatal("genuine oauth session not frozen for oauth logout", err)
	}

	// Completed MFA: a password-MFA record cannot be relabeled as OAuth, and
	// the real password-MFA record is refused by the logout freeze.
	request, _ := passwordTOTPRotationFixture(t)
	command, _ := request.Command()
	rotation, _ := command.Rotation()
	mfaSpec, _ := rotation.Source.Bindings()
	if fields, err := OAuthLogoutFields(rotation.Source, mfaSpec.LastActivityAt.Add(time.Second).Truncate(time.Microsecond)); err == nil || fields != nil {
		t.Fatal("MFA-completed session frozen for oauth logout", err)
	}
	relabeled := mfaSpec
	relabeled.Authentication.Proof.Method = "oauth"
	if s, err := session.NewSessionWithPasswordMFAAndCSRF(relabeled, rotation.Source.MFAAuthentication(), rotation.Source.CSRFState()); err == nil {
		if fields, err := OAuthLogoutFields(s, until); err == nil || fields != nil {
			t.Fatal("oauth session with MFA frozen for oauth logout", err)
		}
	}

	// Continuation: only password sessions continue; a continued record is
	// refused by the logout freeze.
	if _, err := session.ContinuePasswordSession(record, session.CredentialContinuationSpec{CommandID: "AQEBAQEBAQEBAQEBAQEBAQ", BeforeAuthorityVersion: 7, BeforeCredentialVersion: 9}); err == nil {
		t.Fatal("oauth session continued")
	}
	continued := continuedRecordFixture(t, true)
	cs, _ := continued.Bindings()
	if fields, err := OAuthLogoutFields(continued, cs.LastActivityAt.Add(time.Second).Truncate(time.Microsecond)); err == nil || fields != nil {
		t.Fatal("continued session frozen for oauth logout", err)
	}
}
