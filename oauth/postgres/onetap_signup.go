package postgres

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/email"
	kernel "github.com/faustbrian/go-identity/postgres"
	database "github.com/faustbrian/go-postgres"
)

// OneTapSignupConfig explicitly selects first-account creation for one strict
// generic signed-assertion issuer. Start.Provider must project signed email and
// email_verified using NewOIDCProviderWithClaims. Address/Domain select the same
// mailbox reuse policy as other registration paths. PolicyVersion versions the
// opt-in policy. Install OneTapSignupMigrationSource before enabling this profile.
// Occupied mailboxes never select an incumbent user or fall back to signin.
type OneTapSignupConfig struct {
	Start         OneTapStartConfig
	Completion    OneTapCompletionConfig
	Address       email.AddressParser
	Domain        kernel.OAuthSignupDomainConfig
	PolicyVersion uint64
}

// NewAssertionOneTapSignupServices freezes a private paired initiation and
// completion profile without I/O. Original nonce, browser and command custody
// remain One Tap's; this neither exchanges a code nor installs a provider driver.
// Returned owners share only immutable configuration and the existing coordinator.
func NewAssertionOneTapSignupServices(pool *database.Pool, c OneTapSignupConfig) (*OneTapStartService, *OneTapCompletionService, error) {
	invalid := identity.InvalidInputError{Field: "oauth_onetap_signup_configuration"}
	if c.PolicyVersion == 0 {
		return nil, nil, invalid
	}
	if _, err := c.Address.Parse(email.AddressInput("signup-policy-probe@example.test")); err != nil {
		return nil, nil, invalid
	}
	start, err := NewAssertionOneTapStartService(pool, c.Start)
	if err != nil {
		return nil, nil, err
	}
	domain, err := kernel.NewOAuthSignupDomain(start.directory, c.Domain)
	if err != nil {
		return nil, nil, err
	}
	if err := start.wrapProfile(func(inner [32]byte) ([32]byte, error) {
		frame, err := json.Marshal(struct {
			Start               [32]byte
			Profile, Comparison string
			Policy              uint64
		}{inner, "onetap-signed-assertion-first-account-v1", c.Domain.ComparisonProfile, c.PolicyVersion})
		if err != nil {
			return [32]byte{}, err
		}
		defer clear(frame)
		return sha256.Sum256(frame), nil
	}); err != nil {
		return nil, nil, invalid
	}
	if c.Completion.HostedDomain != "" {
		return nil, nil, invalid
	}
	start.signup = &signupState{domain: domain, address: c.Address, comparison: c.Domain.ComparisonProfile, policy: c.PolicyVersion}
	complete, err := newOneTapCompletionService(start, c.Completion, start.selected.Mode)
	if err != nil {
		return nil, nil, err
	}
	complete.signup = start.signup
	return start, complete, nil
}

func (OneTapSignupConfig) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("oauthpostgres.OneTapSignupConfig(redacted)"))
}
func (OneTapSignupConfig) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "sensitive_configuration"}
}
func (OneTapSignupConfig) MarshalText() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "sensitive_configuration"}
}
