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

// OTPPreferenceStoreConfig explicitly selects native single-factor email/phone
// OTP sessions for durable locale reads and writes. Policy, notice, catalog,
// participant, migration, timeout and borrowed-resource requirements are the
// same as PreferenceStoreConfig; Session selects the OTP owner rather than a
// password credential. Install the OTP-capable session history as well.
// Configuration grants neither authentication nor permission. No credentials
// belong here, and caller-supplied stores or current-authority facts are absent.
type OTPPreferenceStoreConfig struct {
	Supported             []i18n.Locale
	CurrentNoticeVersion  uint64
	PolicyID              string
	PolicyVersion         uint64
	AuditRetentionVersion uint64
	Authorization         authorization.Service
	Clock                 clock.Clock
	Session               sessionpg.OTPSessionServiceConfig
	CSRFKey               session.CSRFKey
	Coordinator           kernel.CoordinatorConfig
	Audit                 kernel.AuditContributor
	Lifecycle             kernel.LifecycleContributor
}

func (OTPPreferenceStoreConfig) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.OTPPreferenceStoreConfig(redacted)"))
}
func (OTPPreferenceStoreConfig) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (OTPPreferenceStoreConfig) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// NewOTPPreferenceStore validates the explicit OTP composition without IO and
// binds the submitted cookie bearer and synchronizer for request-scoped use.
// It returns the existing PreferenceStore port, with its same command/replay,
// notice, CAS, privacy, audit and lifecycle behavior. It accepts no password,
// magic-link, MFA, organization or passkey session. The original verified
// identifier and primary session authorities are fenced in the existing Work.
func NewOTPPreferenceStore(pool *database.Pool, c OTPPreferenceStoreConfig, credentials PreferenceCredentials) (*PreferenceStore, error) {
	factory, err := NewOTPPreferenceStoreFactory(pool, c)
	if err != nil {
		return nil, err
	}
	return factory.ForSession(credentials)
}

// NewOTPPreferenceStoreFactory validates and freezes an OTP-only deployment
// without IO or retaining credentials. ForSession binds each request separately.
// The returned factory borrows the concurrent-safe primary pool and configured
// dependencies for its lifetime, owns no goroutines, and cannot fall back to a
// password profile. Existing NewPreferenceStoreFactory remains password-only.
func NewOTPPreferenceStoreFactory(pool *database.Pool, c OTPPreferenceStoreConfig) (*PreferenceStoreFactory, error) {
	shared := PreferenceStoreConfig{
		Supported: c.Supported, CurrentNoticeVersion: c.CurrentNoticeVersion,
		PolicyID: c.PolicyID, PolicyVersion: c.PolicyVersion, AuditRetentionVersion: c.AuditRetentionVersion,
		Authorization: c.Authorization, Clock: c.Clock, CSRFKey: c.CSRFKey,
		Coordinator: c.Coordinator, Audit: c.Audit, Lifecycle: c.Lifecycle,
		Session: sessionpg.SessionServiceConfig{Repository: c.Session.Repository, Validation: c.Session.Validation},
	}
	return newPreferenceStoreFactory(pool, shared, preferenceSessionSelection{kind: preferenceSessionOTP, otp: c.Session.Profile})
}

func (p *preferencePhase) requireOriginalAuthority(ctx context.Context, w kernel.Work, b identity.CommandBinding) error {
	if p.store.selection.kind == preferenceSessionOAuth {
		return p.requireOriginalOAuthAuthority(ctx, w, b)
	}
	if p.store.selection.kind == preferenceSessionPasswordMFA {
		return p.requireOriginalPasswordMFAAuthority(ctx, w, b)
	}
	if p.store.selection.kind == preferenceSessionMagicLink {
		return p.requireOriginalMagicLinkAuthority(ctx, w, b)
	}
	if p.store.selection.kind == preferenceSessionOTP {
		directory, identifier, policy, err := sessionpg.OriginalOTPSessionAdmission(p.store.selection.otp, p.observed.Session, b)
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
	directory, credential, policy, err := p.originalCredentialAuthority(b)
	if err != nil {
		return identity.ForbiddenError{}
	}
	if err := w.RequireActiveDirectoryAuthority(ctx, p, directory); err != nil {
		return err
	}
	if _, err := w.RequireActiveCredential(ctx, p, credential); err != nil {
		return err
	}
	return w.RequireActiveUserAuthorization(ctx, p, policy)
}
