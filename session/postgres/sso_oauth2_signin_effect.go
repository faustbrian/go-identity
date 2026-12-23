package postgres

import (
	"context"
	"fmt"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
)

// SSOOAuth2SigninEffect persists a linked member's OAuth-only session and
// browser use in the original callback transaction. The native SSO owner
// authenticates the provider and browser, owns Work, and controls disclosure.
// Immutable configuration may be used by distinct serial Works concurrently.
type SSOOAuth2SigninEffect struct {
	effect *ssoSigninEffect
}

// SSOOAuth2OrganizationUpdate applies an already selected provider-owned
// organization update in the original OAuth callback Work after native session
// and browser writes, before organization admission. Implementations must run
// synchronously, use only that Work, neither retain it nor start or finish a
// transaction, and propagate every error. The original command and session
// authority must not change; this port grants no membership or role authority.
type SSOOAuth2OrganizationUpdate interface {
	UpdateSSOOAuth2Organization(context.Context, kernel.Work, kernel.FeatureExecutionContributor, identity.Command, session.Session) error
}

// NewSSOOAuth2SigninEffect selects the OAuth-only profile. The organization
// owner must fence the original selected membership in the same Work. Install
// SSOOAuth2SigninMigrationSource before use. Construction performs no I/O.
func NewSSOOAuth2SigninEffect(c Config, p IdentifierAdmissionConfig, org OrganizationSessionAuthority) (*SSOOAuth2SigninEffect, error) {
	effect, err := newSSOSigninEffect(c, p, org, "sso-oauth2")
	if err != nil {
		return nil, err
	}
	return &SSOOAuth2SigninEffect{effect}, nil
}

// Format redacts all native configuration and borrowed dependencies.
func (*SSOOAuth2SigninEffect) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.SSOOAuth2SigninEffect(redacted)"))
}

// MarshalJSON denies serialization.
func (*SSOOAuth2SigninEffect) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// MarshalText denies serialization.
func (*SSOOAuth2SigninEffect) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// WithLastLoginMethod returns a copy that also records method as the durable
// last-login observation inside each SSO OAuth 2.0 signin's own commit. The
// policy must allow the method. A user without consent for policy's namespace
// and notice gets no write. Install both steps of
// LastLoginMethodMigrationSource first.
func (e *SSOOAuth2SigninEffect) WithLastLoginMethod(policy session.LastLoginMethodPolicy, method session.LoginMethodID) (*SSOOAuth2SigninEffect, error) {
	if e == nil {
		return nil, session.ErrInvalidSessionCommand
	}
	effect, err := e.effect.withLastLoginMethod(policy, method)
	if err != nil {
		return nil, err
	}
	return &SSOOAuth2SigninEffect{effect: effect}, nil
}

func (e *SSOOAuth2SigninEffect) core() *ssoSigninEffect {
	if e == nil {
		return nil
	}
	return e.effect
}

// Apply requires the exact original command, browser transaction and
// provisionally consumed OAuth state. Every error must abort the original Work;
// success is provisional and does not permit credential disclosure.
func (e *SSOOAuth2SigninEffect) Apply(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, command identity.Command, preauth session.PreAuthTransaction) (identity.FeatureReceipt, error) {
	return e.core().apply(ctx, w, owner, command, preauth, nil)
}

// ApplyWithOrganizationUpdate has Apply's contract and invokes update once
// after native session and browser writes, before the first organization fence
// and final expiry check. The update shares the bounded context and original
// transaction; return every error to abort all effects together. Nil and
// typed-nil updates return ErrInvalidSessionCommand without invoking the effect.
func (e *SSOOAuth2SigninEffect) ApplyWithOrganizationUpdate(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, command identity.Command, preauth session.PreAuthTransaction, update SSOOAuth2OrganizationUpdate) (identity.FeatureReceipt, error) {
	if nilIssueDependency(update) {
		return identity.FeatureReceipt{}, session.ErrInvalidSessionCommand
	}
	return e.core().apply(ctx, w, owner, command, preauth, update.UpdateSSOOAuth2Organization)
}

// CheckCurrent rechecks the original session and authority in final admission.
// It never substitutes a newer authority generation or renews the lease.
func (e *SSOOAuth2SigninEffect) CheckCurrent(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, command identity.Command) error {
	return e.core().checkCurrent(ctx, w, owner, command)
}

// Recover reports only the original issuance evidence through RecoveryWork. It
// cannot restore a bearer or establish other callback participants' outcomes.
func (e *SSOOAuth2SigninEffect) Recover(ctx context.Context, w kernel.RecoveryWork, owner kernel.FeatureExecutionContributor) (kernel.RecoveryStatus, error) {
	return e.core().recover(ctx, w, owner)
}

func (e *ssoSigninEffect) consumption(w kernel.Work, owner kernel.FeatureExecutionContributor) (kernel.CapabilityReservationBinding, error) {
	switch e.profile.AuthenticationMethod {
	case "sso-oauth2":
		return w.SSOOAuth2SigninConsumption(owner)
	case "sso-saml":
		return w.SSOSAMLSigninConsumption(owner)
	default:
		return w.SSOOIDCSigninConsumption(owner)
	}
}

func (e *ssoSigninEffect) session(command identity.Command) (session.Session, error) {
	switch e.profile.AuthenticationMethod {
	case "sso-oauth2":
		return SSOOAuth2SigninSession(command)
	case "sso-saml":
		return SSOSAMLSigninSession(command)
	default:
		return SSOOIDCSigninSession(command)
	}
}

func ssoOAuth2SigninIssuanceDigest(binding [32]byte, user, id, family string, record []byte) [32]byte {
	return nativeIssuanceDigest("identity-session-sso-oauth2-signin-issuance-v1\x00", binding, user, id, family, record)
}
