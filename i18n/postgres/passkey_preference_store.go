package postgres

import (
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

// PasskeyPreferenceStoreConfig explicitly selects native identified UV passkey
// sessions for durable locale reads and writes. Policy, notice, catalog, native
// participant, migration, timeout and borrowed-resource requirements are those
// of PreferenceStoreConfig. Session.Authority must be the owned native passkey
// PostgreSQL authority against this same primary database, including its trusted
// RP and the original known-empty MFA generation. Install those owner histories
// before use. Configuration grants neither authentication nor permission.
type PasskeyPreferenceStoreConfig struct {
	Supported             []i18n.Locale
	CurrentNoticeVersion  uint64
	PolicyID              string
	PolicyVersion         uint64
	AuditRetentionVersion uint64
	Authorization         authorization.Service
	Clock                 clock.Clock
	Session               sessionpg.PasskeySessionServiceConfig
	CSRFKey               session.CSRFKey
	Coordinator           kernel.CoordinatorConfig
	Audit                 kernel.AuditContributor
	Lifecycle             kernel.LifecycleContributor
}

func (PasskeyPreferenceStoreConfig) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.PasskeyPreferenceStoreConfig(redacted)"))
}
func (PasskeyPreferenceStoreConfig) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (PasskeyPreferenceStoreConfig) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// NewPasskeyPreferenceStore validates the explicit passkey composition without
// IO and binds original cookie bearer/synchronizer custody for request-scoped
// use. It returns the existing PreferenceStore with unchanged notice, CAS,
// privacy, audit and original-command recovery semantics. It admits no password,
// OTP, completed MFA or organization session and requires no new assertion.
// Every mutation fences the original RP/credential/current user/session/CSRF
// and known-empty MFA authority in Apply and final checks of the sole Work.
func NewPasskeyPreferenceStore(pool *database.Pool, c PasskeyPreferenceStoreConfig, credentials PreferenceCredentials) (*PreferenceStore, error) {
	factory, err := NewPasskeyPreferenceStoreFactory(pool, c)
	if err != nil {
		return nil, err
	}
	return factory.ForSession(credentials)
}

// NewPasskeyPreferenceStoreFactory freezes explicit passkey-only deployment
// configuration without IO or credentials. ForSession binds each request
// separately. The concurrent-safe primary pool and configured dependencies are
// borrowed for its lifetime; it owns no goroutines or additional journal.
// Neither admission nor replay renews original authentication or freshness.
// Existing password/OTP constructors and read-only adapters are unchanged.
func NewPasskeyPreferenceStoreFactory(pool *database.Pool, c PasskeyPreferenceStoreConfig) (*PreferenceStoreFactory, error) {
	shared := PreferenceStoreConfig{
		Supported: c.Supported, CurrentNoticeVersion: c.CurrentNoticeVersion,
		PolicyID: c.PolicyID, PolicyVersion: c.PolicyVersion, AuditRetentionVersion: c.AuditRetentionVersion,
		Authorization: c.Authorization, Clock: c.Clock, CSRFKey: c.CSRFKey,
		Coordinator: c.Coordinator, Audit: c.Audit, Lifecycle: c.Lifecycle,
		Session: sessionpg.SessionServiceConfig{Repository: c.Session.Repository, Validation: c.Session.Validation},
	}
	return newPreferenceStoreFactory(pool, shared, preferenceSessionSelection{
		kind: preferenceSessionPasskey, passkey: sessionpg.PasskeySessionAdmission{Profile: c.Session.Profile, Authority: c.Session.Authority},
	})
}

func (p *preferencePhase) originalCredentialAuthority(b identity.CommandBinding) (kernel.DirectoryAuthorityAdmission, kernel.CredentialAdmission, kernel.UserAuthorizationAdmission, error) {
	if p.store.selection.kind == preferenceSessionPasskey {
		return sessionpg.OriginalPasskeySessionAdmission(p.store.selection.passkey.Profile, p.observed.Session, b)
	}
	return sessionpg.OriginalSessionAdmission(p.store.config.Session.Profile, p.observed.Session, b)
}
