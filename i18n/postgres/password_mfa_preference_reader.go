package postgres

import (
	"context"
	"fmt"
	"time"
	"unicode/utf8"

	authentication "github.com/faustbrian/go-authentication/v2"
	authorization "github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/i18n"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	database "github.com/faustbrian/go-postgres"
)

// PasswordMFAPreferenceReaderConfig selects one native password profile for
// both verified-password and completed password/MFA sessions. It grants no
// mutation authority. Authorization and Clock are borrowed concurrent-safe
// dependencies; PolicyVersion must match the current locale-read decision.
// MaximumDuration bounds the whole read and must be between 1ms and 5s.
type PasswordMFAPreferenceReaderConfig struct {
	Session         sessionpg.SessionServiceConfig
	Authorization   authorization.Service
	Clock           clock.Clock
	PolicyVersion   uint64
	MaximumDuration time.Duration
}

// PasswordMFAPreferenceReader reads the exact current subject's durable locale
// through native password or completed password/MFA session authority. It owns
// no credentials, cache, goroutines or write/lifecycle participants. The borrowed
// primary pool and configured dependencies must outlive concurrent Read calls.
// Trusted-device, passkey, organization and other methods remain unselected.
type PasswordMFAPreferenceReader struct {
	pool            *database.Pool
	authority       preferenceReadAuthority
	maximumDuration time.Duration
}

// NewPasswordMFAPreferenceReader validates native composition without IO.
// Install the selected session/password/MFA owner histories and the preference
// schema before calling Read. Authentication never falls back to another owner
// when the stored provenance or its current factor authority fails validation.
func NewPasswordMFAPreferenceReader(pool *database.Pool, c PasswordMFAPreferenceReaderConfig) (*PasswordMFAPreferenceReader, error) {
	invalid := i18n.PreferenceInputError{}
	if pool == nil || pool.Raw() == nil || nilPreferenceDependency(c.Authorization) || nilPreferenceDependency(c.Clock) || c.PolicyVersion == 0 || c.MaximumDuration < time.Millisecond || c.MaximumDuration > 5*time.Second {
		return nil, invalid
	}
	profile := c.Session.Profile
	if profile.AuthenticationMethod != "password" || profile.CredentialKind != identity.CredentialPassword || profile.CredentialOwner != "identity/password" {
		return nil, invalid
	}
	sessions, err := sessionpg.NewSelectedSessionService(pool, sessionpg.SelectedSessionServiceConfig{
		Repository: c.Session.Repository,
		Validation: c.Session.Validation,
		Admission: sessionpg.SelectedSessionAdmissionConfig{
			SingleFactor: sessionpg.SingleFactorSessionAdmissionConfig{Verified: &profile},
			MFAPassword:  &profile,
		},
	})
	if err != nil {
		return nil, invalid
	}
	return &PasswordMFAPreferenceReader{
		pool:            pool,
		authority:       preferenceReadAuthority{sessions: sessions, authorization: c.Authorization, clock: c.Clock, policyVersion: c.PolicyVersion},
		maximumDuration: c.MaximumDuration,
	}, nil
}

// Read borrows the bearer for this invocation only. A real current session,
// exact tenant/subject and revision-matched identity.i18n.get decision precede
// the bounded primary lookup. The original observation's exclusive deadline
// remains authoritative through disclosure, including an absence result.
// Missing preferences return PreferenceNotFoundError; no fallback is persisted.
// Invalid input, denial and unavailable providers retain the existing typed
// preference errors without exposing credentials or provider diagnostics.
func (r *PasswordMFAPreferenceReader) Read(ctx context.Context, bearer authentication.BearerCredential, key i18n.PreferenceKey) (value i18n.Preference, err error) {
	defer func() {
		if recover() != nil {
			value, err = i18n.Preference{}, i18n.PreferenceUnavailableError{}
		}
	}()
	if ctx == nil || r == nil || r.pool == nil || r.authority.sessions == nil || !validPreferenceReadKey(key) {
		return i18n.Preference{}, i18n.PreferenceInputError{}
	}
	if err := ctx.Err(); err != nil {
		return i18n.Preference{}, err
	}
	bounded, cancel := context.WithTimeout(ctx, r.maximumDuration)
	defer cancel()
	observed, _, err := r.authority.authenticate(bounded, bearer, key, "identity.i18n.get")
	if canceled := bounded.Err(); canceled != nil {
		return i18n.Preference{}, canceled
	}
	if err != nil {
		return i18n.Preference{}, err
	}
	value, err = readCurrentPreference(bounded, r.pool, key, observed, r.authority.clock)
	if canceled := bounded.Err(); canceled != nil {
		return i18n.Preference{}, canceled
	}
	// Absence can select a lower-priority locale, so it requires the same fresh
	// original authority as disclosure; the password-only writer is unchanged.
	if observed.ValidateAt(r.authority.clock.Now()) != nil {
		return i18n.Preference{}, i18n.PreferenceDeniedError{}
	}
	if err != nil {
		return i18n.Preference{}, err
	}
	locale, parseErr := i18n.CanonicalLocale(value.Locale)
	if parseErr != nil || string(locale) != value.Locale || value.TenantID != key.TenantID || value.SubjectID != key.SubjectID || value.Version == 0 || value.ConsentNoticeVersion == 0 {
		return i18n.Preference{}, i18n.PreferenceUnavailableError{}
	}
	return value, nil
}

func validPreferenceReadKey(key i18n.PreferenceKey) bool {
	for _, value := range []string{string(key.TenantID), string(key.SubjectID)} {
		if len(value) == 0 || len(value) > 128 || !utf8.ValidString(value) {
			return false
		}
		for _, r := range value {
			if r <= ' ' || r == 0x7f {
				return false
			}
		}
	}
	return true
}

func (PasswordMFAPreferenceReaderConfig) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.PasswordMFAPreferenceReaderConfig(redacted)"))
}
func (PasswordMFAPreferenceReaderConfig) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (PasswordMFAPreferenceReaderConfig) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

func (PasswordMFAPreferenceReader) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.PasswordMFAPreferenceReader(redacted)"))
}
func (PasswordMFAPreferenceReader) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (PasswordMFAPreferenceReader) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
