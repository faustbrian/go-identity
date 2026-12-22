package postgres

import (
	"context"
	"fmt"
	"strings"
	"time"

	policy "github.com/faustbrian/go-authorization/v3/postgres"
	identity "github.com/faustbrian/go-identity"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	database "github.com/faustbrian/go-postgres"
)

// MFAPhoneOTPSessionServiceConfig explicitly selects an original phone
// SMS-code primary plus confirmed TOTP. Single-factor OTP and magic-link MFA
// readers remain disjoint. The pool outlives calls; install directory,
// authorization, MFA/TOTP and complete session histories, including
// PhoneOTPMFARecordMigrationSource. Validation retains its clock/keys/budgets.
type MFAPhoneOTPSessionServiceConfig struct {
	Repository Config
	Profile    MagicLinkAdmissionConfig
	Validation session.ServiceConfig
}

// NewMFAPhoneOTPSessionService composes current primary owners without IO,
// writes, goroutines or caches. The original verified phone, exact confirmed
// factor enrollment and current factor generation remain mandatory; expired
// code or continuation times are history, not renewed evidence. Cache custody
// has its own profile and cannot be promoted into another reader.
func NewMFAPhoneOTPSessionService(pool *database.Pool, c MFAPhoneOTPSessionServiceConfig) (*session.SessionService, error) {
	profile := OTPAdmissionConfig(c.Profile)
	if !profile.valid() || profile.Audience != c.Validation.Audience || c.Repository.MaximumDuration > c.Validation.MaximumDuration {
		return nil, session.ErrInvalidInput
	}
	native, err := NewRepository(pool, c.Repository)
	if err != nil {
		return nil, err
	}
	domain, err := kernel.NewRepository(pool, kernel.Config{MaximumDuration: c.Repository.MaximumDuration})
	if err != nil {
		return nil, err
	}
	authority, err := policy.NewAuthorityStore(pool.Raw(), c.Repository.MaximumDuration)
	if err != nil {
		return nil, session.ErrInvalidInput
	}
	factors, err := mfapg.NewTOTPSessionFactorReader(pool, c.Repository.MaximumDuration)
	if err != nil {
		return nil, session.ErrInvalidInput
	}
	p := MagicLinkAdmissionConfig{GlobalAuthorityID: strings.Clone(profile.GlobalAuthorityID), PolicyNamespace: strings.Clone(profile.PolicyNamespace), Audience: strings.Clone(profile.Audience)}
	r := &primarySessionReader{native: native, domain: domain, policy: authority, clock: c.Validation.Clock, mfaPhoneOTP: &p, mfaFactors: factors}
	cacheProfile := nativeAdmissionCacheProfile("native-mfa-phone-otp-totp-session-v1", c.Repository.Schema, p.GlobalAuthorityID, p.PolicyNamespace, p.Audience)
	return session.NewProfileSessionService(r, c.Validation, session.AuthenticationOTP, cacheProfile)
}

// mfaPhoneOTPSessionAdmission derives current owners only for the TOTP-only
// phone SMS-code primary; any other OTP or factor provenance denies.
func mfaPhoneOTPSessionAdmission(c MagicLinkAdmissionConfig, record session.Session) (kernel.DirectoryAuthorityQuery, policy.AuthorityScope, error) {
	s, err := record.Bindings()
	m, me := record.MFAAuthentication().Bindings()
	primary, pe := record.OTPAuthentication().Bindings()
	if err != nil || me != nil || pe != nil || !OTPAdmissionConfig(c).valid() || s.Audience != c.Audience || s.Authentication.Kind != session.AuthenticationOTP || m.Method != "totp" || m.PrimaryCommandID != primary.CommandID || primary.IdentifierKind != identity.IdentifierPhone {
		return kernel.DirectoryAuthorityQuery{}, policy.AuthorityScope{}, session.ErrUnauthenticated
	}
	key, err := mfapg.FactorAuthorityKey(s.TenantID, s.UserID)
	if err != nil {
		return kernel.DirectoryAuthorityQuery{}, policy.AuthorityScope{}, session.ErrUnauthenticated
	}
	factor := session.OptionalAuthorityBinding{Present: true, Binding: session.AuthorityBinding{ScopeKey: key, Version: m.FactorAuthorityVersion}}
	return verifiedIdentifierSessionAdmissionWithFactor(OTPAdmissionConfig(c), s, factor)
}

func (r *primarySessionReader) observeMFAPhoneOTP(ctx context.Context, stored StoredSession, start time.Time) (session.SessionObservation, error) {
	q, scope, err := mfaPhoneOTPSessionAdmission(*r.mfaPhoneOTP, stored.Session)
	if err != nil {
		return session.SessionObservation{}, err
	}
	s, _ := stored.Session.Bindings()
	m, _ := stored.Session.MFAAuthentication().Bindings()
	p, _ := stored.Session.OTPAuthentication().Bindings()
	factor, err := r.mfaFactors.Read(ctx, s.TenantID, s.UserID, m.FactorID)
	if err != nil {
		return session.SessionObservation{}, observationError(err)
	}
	if factor.EnrollmentVersion != m.EnrollmentVersion {
		return session.SessionObservation{}, session.ErrUnauthenticated
	}
	observed, err := r.observeVerifiedIdentifier(ctx, stored, start, q, scope, verifiedIdentifierProvenance{p.IdentifierID, identity.IdentifierPhone, p.IdentifierVersion, p.VerificationVersion})
	if err != nil {
		return session.SessionObservation{}, err
	}
	a, _ := observed.Current.Bindings()
	a.Factor.Binding.Version = factor.AuthorityVersion
	observed.Current, err = session.NewAuthoritySnapshot(a)
	if err != nil {
		return session.SessionObservation{}, session.ErrUnavailable
	}
	// Preserve original ReadStartedAt/ValidUntil; this owner read cannot renew it.
	return observed, nil
}

// Format redacts deployment and key configuration.
func (MFAPhoneOTPSessionServiceConfig) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.MFAPhoneOTPSessionServiceConfig(redacted)"))
}

// MarshalJSON rejects implicit correlated configuration export.
func (MFAPhoneOTPSessionServiceConfig) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// MarshalText rejects implicit export and map-key disclosure.
func (MFAPhoneOTPSessionServiceConfig) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
