package reference

import (
	"fmt"

	oauthpg "github.com/faustbrian/go-identity/oauth/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
)

// OneTapSignupConfiguration selects neutral first-account creation under the
// original One Tap command. The generic provider must project signed email and
// email_verified; mailbox normalization and retirement keys come from the
// required PasswordSignup owner. No incumbent signin or mailbox-based linking
// fallback is selected. Install all selected migration histories first.
type OneTapSignupConfiguration struct{ PolicyVersion uint64 }

func composeOneTapSignup(c StoreConfiguration, d ReferenceDependencies, start oauthpg.OneTapStartConfig, completion oauthpg.OneTapCompletionConfig) (*oauthpg.OneTapStartService, *oauthpg.OneTapCompletionService, error) {
	return oauthpg.NewAssertionOneTapSignupServices(d.PostgreSQL, oauthpg.OneTapSignupConfig{Start: start, Completion: completion, Address: c.PasswordSignup.Native.Address, Domain: kernel.OAuthSignupDomainConfig(c.PasswordSignup.Native.RegistrationDomain), PolicyVersion: c.OneTap.Signup.PolicyVersion})
}

func (OneTapSignupConfiguration) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("reference.OneTapSignupConfiguration(redacted)"))
}
func (OneTapSignupConfiguration) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (OneTapSignupConfiguration) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
