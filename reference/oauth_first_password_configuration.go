package reference

import (
	"crypto/ed25519"
	"fmt"
	"log/slog"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/oauth"
	oauthpg "github.com/faustbrian/go-identity/oauth/postgres"
	"github.com/faustbrian/go-identity/password"
	passwordpg "github.com/faustbrian/go-identity/password/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	riskpg "github.com/faustbrian/go-identity/risk/postgres"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
)

// OAuthFirstPasswordConfiguration selects original single-factor OAuth
// reauthentication and keyed initial-password creation, without HTTP. The
// selected SocialOAuth.Signin supplies the exact generic OIDC providers,
// original session profile, origin, RP keys, capability and coordinator. No
// caller may supply a proof source or substitute a session/provider profile.
// Signing custody must remain available for retained proofs and recovery.
// Screening retains mandatory HIBP; Now must be absent so the graph binds its
// clock. Counters selects the graph's durable risk policy; reauthentication
// derives its explicit RP policy without changing the existing social owner.
// RequestKeys and IntentKey select distinct retained native correlation, not
// another Work or journal. Dependencies are borrowed, bounded, concurrent-safe
// and must outlive the graph. Construction performs no I/O.
type OAuthFirstPasswordConfiguration struct {
	SigningKey          oauthpg.ReauthenticationSigningKey
	VerificationKeys    map[string]ed25519.PublicKey
	Issuer, Environment string
	Screening           password.HashPreparationConfig
	CredentialID        identity.CredentialID
	PolicyID            string
	MaximumAge          time.Duration
	RequestKeys         kernel.RequestKeyConfig
	IntentKey           [32]byte
	ActiveEnvelopeKeyID string
	Counters            riskpg.Config
}

type oauthFirstPasswordState struct {
	producer *oauthpg.ReauthenticationService
	keyed    *passwordpg.KeyedOAuthFirstPasswordService
}

func validateOAuthFirstPasswordSelection(c StoreConfiguration) error {
	if c.OAuthFirstPassword == nil {
		return nil
	}
	if c.SocialOAuth == nil || c.SocialOAuth.Signin == nil || c.Session == nil || c.OTP == nil || c.PasswordSignin == nil || c.PasswordSignup == nil ||
		c.ProviderDiscovery != nil || c.OAuthWorkload != nil || c.Passkey != nil && c.Passkey.Standalone != nil {
		return identity.InvalidInputError{Field: "reference_oauth_first_password"}
	}
	return nil
}

func composeOAuthFirstPassword(c StoreConfiguration, d ReferenceDependencies, source *socialOAuthState) (*oauthFirstPasswordState, error) {
	if err := validateOAuthFirstPasswordSelection(c); err != nil {
		return nil, err
	}
	if c.OAuthFirstPassword == nil {
		return nil, nil
	}
	invalid := identity.InvalidInputError{Field: "reference_oauth_first_password"}
	keys, ok := d.EnvelopeKeys.(*keyring.Provider)
	if d.PostgreSQL == nil || !ok || keys == nil || source == nil || source.owner == nil || source.signin == nil || source.signin.complete == nil || !oauthFirstPasswordPoliciesMatch(c) {
		return nil, invalid
	}
	p, o := c.OAuthFirstPassword, c.SocialOAuth
	if p.Screening.Now != nil || p.Screening.Timeout > c.OTP.Timeout || c.PasswordSignin.Native.Repository.MaximumDuration > c.OTP.Timeout ||
		p.RequestKeys.Namespace == o.ConfigurationID+".reauthentication" || p.RequestKeys.Namespace == c.OTP.RequestKeys.Namespace {
		return nil, invalid
	}
	providers := make([]*oauth.OIDCProvider, len(o.Providers))
	for i, provider := range o.Providers {
		selected, ok := provider.(*oauth.OIDCProvider)
		if !ok || selected == nil {
			return nil, invalid
		}
		providers[i] = selected
	}
	// This is the exact profile assembled by NewSigninCompletionService, not
	// the common graph's ordinary-password profile or an injected proof owner.
	execution, completion := c.Session.Native.Execution, o.Signin.Completion
	validation := c.Session.Native.Validation
	validation.Clock = execution.Clock
	// #nosec G101 -- identifier-admission profile names, not credentials.
	sessions := sessionpg.SessionServiceConfig{Repository: execution.Repository, Validation: validation,
		Profile: sessionpg.IdentifierAdmissionConfig{GlobalAuthorityID: execution.Profile.GlobalAuthorityID,
			PolicyNamespace: completion.PolicyNamespace, Audience: completion.Audience, AuthenticationMethod: "oauth",
			CredentialKind: identity.CredentialProvider, CredentialOwner: "identity/oauth"}}
	reauthenticationCounters, err := oauthFirstPasswordReauthenticationCounters(p.Counters)
	if err != nil {
		return nil, invalid
	}
	producer, err := oauthpg.NewReauthenticationService(d.PostgreSQL, oauthpg.ReauthenticationConfig{
		Schema: o.Schema, ConfigurationID: o.ConfigurationID, PolicyID: o.PolicyID, Origin: o.Origin,
		Providers: providers, Session: sessions, CSRFKeys: c.Session.CSRFKeys, Coordinator: o.Coordinator, Counters: reauthenticationCounters,
		Capability: o.Issuer, CapabilityPreparation: c.PasswordSignup.Preparation,
		MaximumDuration: o.MaximumDuration, StateLifetime: o.StateLifetime, AuditRetentionPolicyVersion: execution.AuditRetentionVersion,
		IntentKey: o.IntentKey, CurrentStateKeyVersion: o.CurrentStateKeyVersion, StateKeys: o.StateKeys,
		CurrentPKCEKeyVersion: o.CurrentPKCEKeyVersion, PKCECommitmentKeys: o.PKCECommitmentKeys,
		CurrentEnvelopeKey: o.CurrentEnvelopeKey, EnvelopeKeys: o.EnvelopeKeys,
		SigningKey: p.SigningKey, VerificationKeys: p.VerificationKeys, Issuer: p.Issuer, Environment: p.Environment,
		Audience: completion.Audience, RetainFirstPasswordOrigin: true,
	})
	if err != nil {
		return nil, err
	}
	counters, err := riskpg.NewRepository(p.Counters)
	if err != nil {
		return nil, err
	}
	screening := p.Screening
	screening.Now = execution.Clock.Now
	native, err := passwordpg.NewOAuthFirstPasswordService(d.PostgreSQL, passwordpg.OAuthFirstPasswordConfig{
		Repository: c.PasswordSignin.Native.Repository, Coordinator: o.Coordinator, Session: sessions,
		CSRFKeys: c.Session.CSRFKeys, Proofs: producer, Counters: counters, Screening: screening,
		CredentialID: p.CredentialID, PolicyID: p.PolicyID, Origin: o.Origin, MaximumAge: p.MaximumAge,
	})
	if err != nil {
		return nil, err
	}
	keyedConfig, err := passwordpg.NewKeyedOAuthFirstPasswordConfig(p.RequestKeys, p.IntentKey, p.ActiveEnvelopeKeyID)
	if err != nil {
		return nil, err
	}
	keyed, err := passwordpg.NewKeyedOAuthFirstPasswordService(native, keyedConfig, keys)
	if err != nil {
		return nil, err
	}
	return &oauthFirstPasswordState{producer: producer, keyed: keyed}, nil
}

func oauthFirstPasswordReauthenticationCounters(counters riskpg.Config) (riskpg.Config, error) {
	if counters.CommandCounters == nil {
		return riskpg.Config{}, identity.InvalidInputError{Field: "reference_oauth_first_password_counters"}
	}
	command := *counters.CommandCounters
	policy, err := command.Policy.WithOAuthReauthentication()
	if err != nil {
		return riskpg.Config{}, err
	}
	command.Policy = policy
	counters.CommandCounters = &command
	return counters, nil
}

func oauthFirstPasswordPoliciesMatch(c StoreConfiguration) bool {
	p, o := c.OAuthFirstPassword, c.SocialOAuth
	if p == nil || o == nil || o.Coordinator.AdmissionPolicy == nil || o.Coordinator.QueryPolicy == nil || p.Counters.CommandCounters == nil || p.Counters.Schema != o.Counters.Schema {
		return false
	}
	selected := c.Velocity.Native.Policy
	if c.DurableAdmission != nil {
		selected = c.DurableAdmission.Policy
	}
	if p.Counters.CommandCounters.Policy != selected {
		return false
	}
	for _, policy := range []*kernel.CommandQueryPolicy{o.Coordinator.QueryPolicy, &p.RequestKeys.Policy} {
		if policy.PolicyVersion != o.Coordinator.AdmissionPolicy.PolicyVersion || !sameServerAuthorization(policy.Authorization, o.Coordinator.AdmissionPolicy.Authorization) {
			return false
		}
	}
	admission, err := selected.Admit("identity.password.set")
	return err == nil && admission.PolicyVersion == p.Counters.PolicyVersion
}

func (OAuthFirstPasswordConfiguration) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("reference.OAuthFirstPasswordConfiguration(redacted)"))
}
func (OAuthFirstPasswordConfiguration) LogValue() slog.Value {
	return slog.StringValue("reference.OAuthFirstPasswordConfiguration(redacted)")
}
func (OAuthFirstPasswordConfiguration) MarshalJSON() ([]byte, error) {
	return nil, password.ErrSensitiveSerialization
}
func (OAuthFirstPasswordConfiguration) MarshalText() ([]byte, error) {
	return nil, password.ErrSensitiveSerialization
}
