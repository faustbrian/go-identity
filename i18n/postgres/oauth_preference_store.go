package postgres

import (
	"context"
	"fmt"

	authorization "github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/i18n"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	database "github.com/faustbrian/go-postgres"
)

// OAuthPreferenceStoreConfig explicitly selects native single-factor OAuth
// sessions for durable locale reads and writes. Session.Profile must select
// oauth/provider/identity/oauth against the same primary database. Install the
// linked-account, known-empty factor, session/CSRF and existing preference
// histories before use. Policy, notice, catalog, participant and borrowed-resource
// requirements match PreferenceStoreConfig. Configuration grants no authority.
type OAuthPreferenceStoreConfig struct {
	Supported             []i18n.Locale
	CurrentNoticeVersion  uint64
	PolicyID              string
	PolicyVersion         uint64
	AuditRetentionVersion uint64
	Authorization         authorization.Service
	Clock                 clock.Clock
	Session               sessionpg.SessionServiceConfig
	CSRFKey               session.CSRFKey
	Coordinator           kernel.CoordinatorConfig
	Audit                 kernel.AuditContributor
	Lifecycle             kernel.LifecycleContributor
}

func (OAuthPreferenceStoreConfig) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.OAuthPreferenceStoreConfig(redacted)"))
}
func (OAuthPreferenceStoreConfig) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (OAuthPreferenceStoreConfig) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// NewOAuthPreferenceStore validates the explicit native OAuth composition
// without IO and binds original cookie bearer/synchronizer custody for one
// invocation. It preserves the existing notice, CAS, privacy, audit, lifecycle
// and exact-command recovery behavior; no provider call or new login is made.
// Password, OTP, passkey, MFA and organization sessions remain unselected.
func NewOAuthPreferenceStore(pool *database.Pool, c OAuthPreferenceStoreConfig, credentials PreferenceCredentials) (*PreferenceStore, error) {
	factory, err := NewOAuthPreferenceStoreFactory(pool, c)
	if err != nil {
		return nil, err
	}
	return factory.ForSession(credentials)
}

// NewOAuthPreferenceStoreFactory freezes OAuth-only deployment configuration
// without IO or credentials. ForSession binds independent requests. The primary
// pool and configured dependencies are borrowed; the factory owns no goroutines,
// journal, SQL or new deadline. Apply and final-to-commit checks fence the exact
// original directory, linked credential, policy, empty factor generation,
// session/family and CSRF without renewing authentication or freshness.
func NewOAuthPreferenceStoreFactory(pool *database.Pool, c OAuthPreferenceStoreConfig) (*PreferenceStoreFactory, error) {
	shared := PreferenceStoreConfig{
		Supported: c.Supported, CurrentNoticeVersion: c.CurrentNoticeVersion,
		PolicyID: c.PolicyID, PolicyVersion: c.PolicyVersion, AuditRetentionVersion: c.AuditRetentionVersion,
		Authorization: c.Authorization, Clock: c.Clock, Session: c.Session, CSRFKey: c.CSRFKey,
		Coordinator: c.Coordinator, Audit: c.Audit, Lifecycle: c.Lifecycle,
	}
	return newPreferenceStoreFactory(pool, shared, preferenceSessionSelection{kind: preferenceSessionOAuth})
}

func (p *preferencePhase) requireOriginalOAuthAuthority(ctx context.Context, w kernel.Work, b identity.CommandBinding) error {
	directory, credential, policy, err := sessionpg.OriginalOAuthSessionAdmission(p.store.config.Session.Profile, p.observed.Session, b)
	if err != nil {
		return identity.ForbiddenError{}
	}
	if err := w.RequireActiveDirectoryAuthority(ctx, p, directory); err != nil {
		return err
	}
	if err := w.RequireLinkedProviderCredential(ctx, p, credential); err != nil {
		return err
	}
	if err := w.RequireActiveUserAuthorization(ctx, p, policy); err != nil {
		return err
	}
	return mfapg.RequireOAuthLocaleSessionFactors(ctx, w, p, p.observed.Session)
}
