package postgres

import (
	"context"
	"fmt"

	identity "github.com/faustbrian/go-identity"
)

// SSOSAMLJITDomainConfig selects the directory owner's existing comparison
// and identifier-retirement policy. Construction copies retained keys; these
// are identifier history keys, not provider credentials or callback proof.
type SSOSAMLJITDomainConfig struct {
	ComparisonProfile           string
	CurrentIdentifierKeyVersion uint32
	RetainedIdentifierKeys      map[uint32][32]byte
}

func (SSOSAMLJITDomainConfig) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.SSOSAMLJITDomainConfig(redacted)"))
}

func (SSOSAMLJITDomainConfig) MarshalJSON() ([]byte, error) { return nil, invalidSSOSAMLJIT() }

// MarshalText denies implicit publication of identifier policy keys.
func (SSOSAMLJITDomainConfig) MarshalText() ([]byte, error) { return nil, invalidSSOSAMLJIT() }

// SSOSAMLJITDomain selects the native SAML profile of the existing protected
// enterprise directory creator. It owns no transaction, policy decision, token,
// membership or session. It borrows the repository and original synchronous
// callback Work; use Work serially and never retain it beyond that invocation.
type SSOSAMLJITDomain struct {
	directory *SSOOIDCJITDomain
}

func (SSOSAMLJITDomain) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.SSOSAMLJITDomain(redacted)"))
}

func (SSOSAMLJITDomain) MarshalJSON() ([]byte, error) { return nil, invalidSSOSAMLJIT() }

// MarshalText denies implicit publication of borrowed directory configuration.
func (SSOSAMLJITDomain) MarshalText() ([]byte, error) { return nil, invalidSSOSAMLJIT() }

// NewSSOSAMLJITDomain validates composition without I/O. Install the existing
// account, credential, identifier normalization/retirement history and the
// protocol-neutral index from SSOOIDCSubjectAvailabilityMigrationSource before
// enabling this profile. Reuse its installed history; do not install it twice.
func NewSSOSAMLJITDomain(r *Repository, c SSOSAMLJITDomainConfig) (*SSOSAMLJITDomain, error) {
	directory, err := NewSSOOIDCJITDomain(r, SSOOIDCJITDomainConfig(c))
	if err != nil {
		return nil, invalidSSOSAMLJIT()
	}
	return &SSOSAMLJITDomain{directory: directory}, nil
}

// Apply creates only the exact initial active user, verified normalized email
// and native SAML account/credential in the original consumed callback Work.
// The trusted SSO owner supplies previously verified assertion/domain evidence
// and current opt-in policy; Identity rechecks durable subject/mailbox occupancy.
// It never links an existing user or reactivates retired identity. Any denial
// poisons Work, and success remains provisional until its coordinator commits.
func (d *SSOSAMLJITDomain) Apply(ctx context.Context, w Work, owner FeatureExecutionContributor, command identity.Command, intent SSOSAMLJITIntent) (identity.User, error) {
	var directory *SSOOIDCJITDomain
	if d != nil {
		directory = d.directory
	}
	return directory.applyJIT(ctx, w, owner, command, ssoJITCreationIntent(intent), ssoSAMLJITCreationProfile())
}

// SSOSAMLJITUser returns only the initial user this original native SAML
// callback just created, for borrowed membership and factor owners. It is not
// a user lookup, authorization grant or renewable lease. Foreign protocols,
// invocations, reconstructed commands and expired original evidence deny and
// poison Work; the same original command may read it in its final commit check.
func (w Work) SSOSAMLJITUser(ctx context.Context, owner FeatureExecutionContributor, command identity.Command) (identity.User, error) {
	return w.ssoJITUser(ctx, owner, command, SSOSAMLSigninOperation())
}

func ssoSAMLJITCreationProfile() ssoJITCreationProfile {
	return ssoJITCreationProfile{
		operation: SSOSAMLSigninOperation(), account: SSOSAMLSigninAccount, invalid: invalidSSOSAMLJIT,
		intentField: func(intent ssoJITCreationIntent) (identity.FeatureField, error) {
			return SSOSAMLJITIntentField(SSOSAMLJITIntent(intent))
		},
	}
}
