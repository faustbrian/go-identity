package postgres

import (
	"context"
	"fmt"

	authorization "github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/i18n"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	database "github.com/faustbrian/go-postgres"
)

// MagicLinkPreferenceStoreConfig explicitly selects native single-factor
// verified-email magic-link sessions for durable locale reads and writes.
// Policy, notice, catalog, participant, migration, timeout and borrowed-resource
// requirements match PreferenceStoreConfig. Install the selected session's
// magic-link history as well. Configuration grants neither authentication nor
// permission and retains no credentials or caller-provided authority facts.
type MagicLinkPreferenceStoreConfig struct {
	Supported             []i18n.Locale
	CurrentNoticeVersion  uint64
	PolicyID              string
	PolicyVersion         uint64
	AuditRetentionVersion uint64
	Authorization         authorization.Service
	Clock                 clock.Clock
	Session               sessionpg.MagicLinkSessionServiceConfig
	CSRFKey               session.CSRFKey
	Coordinator           kernel.CoordinatorConfig
	Audit                 kernel.AuditContributor
	Lifecycle             kernel.LifecycleContributor
}

func (MagicLinkPreferenceStoreConfig) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.MagicLinkPreferenceStoreConfig(redacted)"))
}
func (MagicLinkPreferenceStoreConfig) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (MagicLinkPreferenceStoreConfig) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// NewMagicLinkPreferenceStore validates the selected native composition without
// IO and binds cookie bearer/synchronizer custody for invocation-scoped use.
// It returns the existing PreferenceStore with unchanged notice, CAS, privacy,
// audit, lifecycle and exact-command recovery behavior. Password, OTP, MFA,
// organization and passkey sessions deny; no authentication dimension is dropped.
// Every mutation fences the original verified email, directory, policy, session
// and CSRF in Apply and final checks of the sole Work, without renewing validity.
func NewMagicLinkPreferenceStore(pool *database.Pool, c MagicLinkPreferenceStoreConfig, credentials PreferenceCredentials) (*PreferenceStore, error) {
	factory, err := NewMagicLinkPreferenceStoreFactory(pool, c)
	if err != nil {
		return nil, err
	}
	return factory.ForSession(credentials)
}

// NewMagicLinkPreferenceStoreFactory freezes magic-link-only deployment state
// without IO or credentials. ForSession binds each independent request. The
// concurrent-safe primary pool and configured dependencies are borrowed for its
// lifetime; it owns no goroutines, additional SQL or journal. Historical grant
// expiry does not replace the original session observation's exclusive deadline.
// Existing password/OTP/passkey constructors and read-only adapters are unchanged.
func NewMagicLinkPreferenceStoreFactory(pool *database.Pool, c MagicLinkPreferenceStoreConfig) (*PreferenceStoreFactory, error) {
	shared := PreferenceStoreConfig{
		Supported: c.Supported, CurrentNoticeVersion: c.CurrentNoticeVersion,
		PolicyID: c.PolicyID, PolicyVersion: c.PolicyVersion, AuditRetentionVersion: c.AuditRetentionVersion,
		Authorization: c.Authorization, Clock: c.Clock, CSRFKey: c.CSRFKey,
		Coordinator: c.Coordinator, Audit: c.Audit, Lifecycle: c.Lifecycle,
		Session: sessionpg.SessionServiceConfig{Repository: c.Session.Repository, Validation: c.Session.Validation},
	}
	return newPreferenceStoreFactory(pool, shared, preferenceSessionSelection{kind: preferenceSessionMagicLink, magiclink: c.Session.Profile})
}

func (p *preferencePhase) requireOriginalMagicLinkAuthority(ctx context.Context, w kernel.Work, b identity.CommandBinding) error {
	directory, identifier, policy, err := sessionpg.OriginalMagicLinkSessionAdmission(p.store.selection.magiclink, p.observed.Session, b)
	if err != nil {
		return identity.ForbiddenError{}
	}
	if err := w.RequireActiveDirectoryAuthority(ctx, p, directory); err != nil {
		return err
	}
	if err := w.RequireVerifiedIdentifier(ctx, p, identifier); err != nil {
		return err
	}
	return w.RequireActiveUserAuthorization(ctx, p, policy)
}
