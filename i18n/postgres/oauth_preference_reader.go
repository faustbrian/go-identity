package postgres

import (
	"context"
	"fmt"
	"time"

	authentication "github.com/faustbrian/go-authentication/v2"
	authorization "github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-clock"
	"github.com/faustbrian/go-identity/i18n"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	database "github.com/faustbrian/go-postgres"
)

// OAuthPreferenceReaderConfig selects only native single-factor OAuth
// sessions. It grants no mutation authority. Authorization and Clock are borrowed
// concurrent-safe dependencies; PolicyVersion must match the current locale-read
// decision. MaximumDuration bounds the whole read and must be between 1ms and 5s.
type OAuthPreferenceReaderConfig struct {
	Session         sessionpg.SessionServiceConfig
	Authorization   authorization.Service
	Clock           clock.Clock
	PolicyVersion   uint64
	MaximumDuration time.Duration
}

// OAuthPreferenceReader reads the exact current subject's durable locale through
// native OAuth session authority, including its original linked provider credential.
// It owns no credentials, cache, goroutines or write/lifecycle participants. The
// borrowed primary pool and configured dependencies must outlive concurrent Read
// calls. Password, OTP, magic-link, MFA and other methods remain unselected.
type OAuthPreferenceReader struct {
	pool            *database.Pool
	authority       preferenceReadAuthority
	maximumDuration time.Duration
}

// NewOAuthPreferenceReader validates native composition without IO. Install the
// selected identity/session histories, including provider accounts and known-empty
// factor generations, and the preference schema before calling Read.
// Authentication never falls back to another owner
// when original provenance or current authority fails validation. The existing
// password-only preference writer is unchanged.
func NewOAuthPreferenceReader(pool *database.Pool, c OAuthPreferenceReaderConfig) (*OAuthPreferenceReader, error) {
	invalid := i18n.PreferenceInputError{}
	if pool == nil || pool.Raw() == nil || nilPreferenceDependency(c.Authorization) || nilPreferenceDependency(c.Clock) || c.PolicyVersion == 0 || c.MaximumDuration < time.Millisecond || c.MaximumDuration > 5*time.Second {
		return nil, invalid
	}
	sessions, err := sessionpg.NewSingleFactorSessionService(pool, sessionpg.SingleFactorSessionServiceConfig{
		Repository: c.Session.Repository,
		Validation: c.Session.Validation,
		Admission:  sessionpg.SingleFactorSessionAdmissionConfig{OAuth: &c.Session.Profile},
	})
	if err != nil {
		return nil, invalid
	}
	return &OAuthPreferenceReader{
		pool:            pool,
		authority:       preferenceReadAuthority{sessions: sessions, authorization: c.Authorization, clock: c.Clock, policyVersion: c.PolicyVersion},
		maximumDuration: c.MaximumDuration,
	}, nil
}

// Read borrows the bearer for this invocation only. A real current OAuth session,
// exact tenant/subject and revision-matched identity.i18n.get decision precede
// the bounded primary lookup. The original observation's exclusive deadline
// remains authoritative through disclosure, including an absence result.
// Missing preferences return PreferenceNotFoundError; no fallback is persisted.
// Invalid input, denial and unavailable providers retain the existing typed
// preference errors without exposing credentials or provider diagnostics.
func (r *OAuthPreferenceReader) Read(ctx context.Context, bearer authentication.BearerCredential, key i18n.PreferenceKey) (value i18n.Preference, err error) {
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
	// original authority as disclosure; no OAuth preference mutation is enabled.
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

func (OAuthPreferenceReaderConfig) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.OAuthPreferenceReaderConfig(redacted)"))
}
func (OAuthPreferenceReaderConfig) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (OAuthPreferenceReaderConfig) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

func (OAuthPreferenceReader) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.OAuthPreferenceReader(redacted)"))
}
func (OAuthPreferenceReader) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (OAuthPreferenceReader) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
