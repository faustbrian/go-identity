package postgres

import (
	"context"
	"fmt"
	"time"

	identity "github.com/faustbrian/go-identity"
)

// SSOOAuth2JITDomainConfig selects the directory owner's existing comparison
// and identifier-retirement policy. Construction copies retained keys; these
// are identifier history keys, not provider credentials or callback proof.
type SSOOAuth2JITDomainConfig struct {
	ComparisonProfile           string
	CurrentIdentifierKeyVersion uint32
	RetainedIdentifierKeys      map[uint32][32]byte
}

func (SSOOAuth2JITDomainConfig) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.SSOOAuth2JITDomainConfig(redacted)"))
}

func (SSOOAuth2JITDomainConfig) MarshalJSON() ([]byte, error) { return nil, invalidSSOOAuth2JIT() }

// SSOOAuth2JITDomain selects the native OAuth2 profile of the existing protected
// enterprise directory creator. It owns no transaction, policy decision, token,
// membership or session. It borrows the repository and original synchronous
// callback Work; use Work serially and never retain it beyond that invocation.
type SSOOAuth2JITDomain struct {
	directory *SSOOIDCJITDomain
}

func (SSOOAuth2JITDomain) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.SSOOAuth2JITDomain(redacted)"))
}

func (SSOOAuth2JITDomain) MarshalJSON() ([]byte, error) { return nil, invalidSSOOAuth2JIT() }

// NewSSOOAuth2JITDomain validates composition without I/O. Install the existing
// account, credential, identifier normalization/retirement history and the
// protocol-neutral index from SSOOIDCSubjectAvailabilityMigrationSource before
// enabling this profile. Reuse its installed history; do not install it twice.
func NewSSOOAuth2JITDomain(r *Repository, c SSOOAuth2JITDomainConfig) (*SSOOAuth2JITDomain, error) {
	directory, err := NewSSOOIDCJITDomain(r, SSOOIDCJITDomainConfig(c))
	if err != nil {
		return nil, invalidSSOOAuth2JIT()
	}
	return &SSOOAuth2JITDomain{directory: directory}, nil
}

// Apply creates only the exact initial active user, verified normalized email
// and native OAuth2 account/credential in the original consumed callback Work.
// The trusted SSO owner supplies previously verified endpoint/domain evidence
// and current opt-in policy; Identity rechecks durable subject/mailbox occupancy.
// It never links an existing user or reactivates retired identity. Any denial
// poisons Work, and success remains provisional until its coordinator commits.
func (d *SSOOAuth2JITDomain) Apply(ctx context.Context, w Work, owner FeatureExecutionContributor, command identity.Command, intent SSOOAuth2JITIntent) (identity.User, error) {
	var directory *SSOOIDCJITDomain
	if d != nil {
		directory = d.directory
	}
	return directory.applyJIT(ctx, w, owner, command, ssoJITCreationIntent(intent), ssoOAuth2JITCreationProfile())
}

// SSOOAuth2JITUser returns only the initial user this original native OAuth2
// callback just created, for borrowed membership and factor owners. It is not
// a user lookup, authorization grant or renewable lease. Foreign protocols,
// invocations, reconstructed commands and expired original evidence deny and
// poison Work; the same original command may read it in its final commit check.
func (w Work) SSOOAuth2JITUser(ctx context.Context, owner FeatureExecutionContributor, command identity.Command) (identity.User, error) {
	return w.ssoJITUser(ctx, owner, command, SSOOAuth2SigninOperation())
}

// This private shape contains structural creation metadata only. Public
// protocol-specific entry points select their own command and consumption;
// neither converts provider assertions into another protocol's proof.
type ssoJITCreationIntent struct {
	Account                 ProviderAccountAdmission
	Email                   identity.Identifier
	ComparisonProfile       string
	JITPolicyVersion        uint64
	MembershipPolicyVersion uint64
	ValidUntil              time.Time
}

type ssoJITCreationProfile struct {
	operation   identity.FeatureOperation
	account     func(identity.Command) (ProviderAccountAdmission, error)
	intentField func(ssoJITCreationIntent) (identity.FeatureField, error)
	invalid     func() error
}

func ssoOIDCJITCreationProfile() ssoJITCreationProfile {
	return ssoJITCreationProfile{
		operation: ssoOIDCSigninOperation(), account: SSOOIDCSigninAccount, invalid: invalidSSOOIDCJIT,
		intentField: func(intent ssoJITCreationIntent) (identity.FeatureField, error) {
			return SSOOIDCJITIntentField(SSOOIDCJITIntent(intent))
		},
	}
}

func ssoOAuth2JITCreationProfile() ssoJITCreationProfile {
	return ssoJITCreationProfile{
		operation: SSOOAuth2SigninOperation(), account: SSOOAuth2SigninAccount, invalid: invalidSSOOAuth2JIT,
		intentField: func(intent ssoJITCreationIntent) (identity.FeatureField, error) {
			return SSOOAuth2JITIntentField(SSOOAuth2JITIntent(intent))
		},
	}
}
