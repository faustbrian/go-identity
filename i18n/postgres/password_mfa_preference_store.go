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

// PasswordMFAPreferenceStoreConfig explicitly selects native completed
// password/TOTP sessions for durable locale reads and writes. Policy, notice,
// catalog, participant, timeout and borrowed-resource requirements match
// PreferenceStoreConfig. Install the selected password/MFA session and TOTP
// owner histories as well. Configuration grants neither authentication nor
// permission and retains no credentials or caller-provided authority facts.
type PasswordMFAPreferenceStoreConfig struct {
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

func (PasswordMFAPreferenceStoreConfig) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.PasswordMFAPreferenceStoreConfig(redacted)"))
}
func (PasswordMFAPreferenceStoreConfig) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (PasswordMFAPreferenceStoreConfig) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// NewPasswordMFAPreferenceStore validates native composition without IO and
// binds the original cookie bearer/synchronizer for request-scoped use. It
// returns the existing PreferenceStore with unchanged notice, CAS, privacy,
// audit, lifecycle and exact-command recovery behavior. Single-factor password,
// secondary OTP, recovery-code, passkey and organization sessions deny.
// Mutation fences the original password, confirmed TOTP enrollment/generation,
// directory, policy, session/family and CSRF in Apply and final-to-commit checks
// of the sole Work. It neither consumes MFA nor renews original validity.
func NewPasswordMFAPreferenceStore(pool *database.Pool, c PasswordMFAPreferenceStoreConfig, credentials PreferenceCredentials) (*PreferenceStore, error) {
	factory, err := NewPasswordMFAPreferenceStoreFactory(pool, c)
	if err != nil {
		return nil, err
	}
	return factory.ForSession(credentials)
}

// NewPasswordMFAPreferenceStoreFactory freezes password/TOTP-only deployment
// state without IO or credentials. ForSession binds each independent request.
// The concurrent-safe primary pool and configured dependencies are borrowed
// for its lifetime; it owns no goroutines, additional SQL or journal. Existing
// password/OTP/passkey/magic-link constructors and read-only adapters retain
// their independently selected profiles.
func NewPasswordMFAPreferenceStoreFactory(pool *database.Pool, c PasswordMFAPreferenceStoreConfig) (*PreferenceStoreFactory, error) {
	shared := PreferenceStoreConfig{
		Supported: c.Supported, CurrentNoticeVersion: c.CurrentNoticeVersion,
		PolicyID: c.PolicyID, PolicyVersion: c.PolicyVersion, AuditRetentionVersion: c.AuditRetentionVersion,
		Authorization: c.Authorization, Clock: c.Clock, Session: c.Session, CSRFKey: c.CSRFKey,
		Coordinator: c.Coordinator, Audit: c.Audit, Lifecycle: c.Lifecycle,
	}
	return newPreferenceStoreFactory(pool, shared, preferenceSessionSelection{kind: preferenceSessionPasswordMFA})
}

func (p *preferencePhase) requireOriginalPasswordMFAAuthority(ctx context.Context, w kernel.Work, b identity.CommandBinding) error {
	directory, credential, policy, err := sessionpg.OriginalMFAPasswordSessionAdmission(p.store.config.Session.Profile, p.observed.Session, b)
	if err != nil {
		return identity.ForbiddenError{}
	}
	if err := w.RequireActiveDirectoryAuthority(ctx, p, directory); err != nil {
		return err
	}
	if _, err := w.RequireActiveCredential(ctx, p, credential); err != nil {
		return err
	}
	if err := w.RequireActiveUserAuthorization(ctx, p, policy); err != nil {
		return err
	}
	return mfapg.RequireMFAPasswordLocaleSessionFactors(ctx, w, p, p.observed.Session)
}
