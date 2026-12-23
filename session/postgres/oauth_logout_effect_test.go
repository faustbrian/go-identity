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
