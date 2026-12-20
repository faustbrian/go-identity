package reference

import (
	"fmt"

	"github.com/faustbrian/go-identity/oauth"
	oauthpg "github.com/faustbrian/go-identity/oauth/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
)

// SocialOAuthSignupConfiguration selects one explicit first-account generic
// OIDC profile at the existing oauth preauth/signin-start/callback endpoints.
// Provider must be SocialOAuth.Providers' sole provider and project signed
// email and email_verified claims. Email normalization and retained retirement
// keys come from the already required PasswordSignup owner. PolicyVersion versions
// the startup permission. No mailbox-equality linking or incumbent signin
// fallback is enabled. Install selected migrations before accepting requests.
type SocialOAuthSignupConfiguration struct {
	Provider      *oauth.OIDCProvider
	PolicyVersion uint64
}

func composeSocialSignup(c StoreConfiguration, d ReferenceDependencies, start oauthpg.SigninServiceConfig, completion oauthpg.SigninCompletionConfig) (*oauthpg.SignupService, error) {
	address := c.PasswordSignup.Native.Address
	selected := c.SocialOAuth.Signin.Signup
	domain := kernel.OAuthSignupDomainConfig(c.PasswordSignup.Native.RegistrationDomain)
	return oauthpg.NewSignupService(d.PostgreSQL, oauthpg.SignupServiceConfig{Start: start, Completion: completion, Provider: selected.Provider, Address: address, Domain: domain, PolicyVersion: selected.PolicyVersion})
}

func (SocialOAuthSignupConfiguration) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("reference.SocialOAuthSignupConfiguration(redacted)"))
}
func (SocialOAuthSignupConfiguration) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (SocialOAuthSignupConfiguration) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
