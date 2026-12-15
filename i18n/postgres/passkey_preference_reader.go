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

// PasskeyPreferenceReaderConfig selects one native identified passkey profile,
// including its trusted RP and original known-empty MFA authority. It grants no
// mutation authority. Session.Authority, Authorization and Clock are borrowed
// concurrent-safe dependencies. PolicyVersion selects the current locale-read
// decision; MaximumDuration bounds the whole read and must be 1ms..5s.
type PasskeyPreferenceReaderConfig struct {
	Session         sessionpg.PasskeySessionServiceConfig
	Authorization   authorization.Service
	Clock           clock.Clock
	PolicyVersion   uint64
	MaximumDuration time.Duration
}

// PasskeyPreferenceReader reads the exact current subject's durable locale
// through native RP-bound passkey session authority. Password, completed MFA,
// trusted-device and organization sessions remain unselected. The borrowed
// primary pool and configured dependencies must outlive concurrent Read calls.
// It owns no credentials, resources, goroutines or write/lifecycle participants.
type PasskeyPreferenceReader struct {
	// Admission is passkey-only; sharing the existing disclosure loop preserves
	// its original-deadline, exact-subject and personal-data checks unchanged.
	reader PasswordMFAPreferenceReader
}

// NewPasskeyPreferenceReader validates native composition without IO. Install
// the selected kernel/session, passkey/RP, MFA and preference owner histories
// first. Session.Authority must be the owned passkey PostgreSQL authority against
// the same primary database. Missing or changed original authority denies;
// authentication never falls back to password or infers missing MFA as empty.
func NewPasskeyPreferenceReader(pool *database.Pool, c PasskeyPreferenceReaderConfig) (*PasskeyPreferenceReader, error) {
	invalid := i18n.PreferenceInputError{}
	if pool == nil || pool.Raw() == nil || nilPreferenceDependency(c.Authorization) || nilPreferenceDependency(c.Clock) || c.PolicyVersion == 0 || c.MaximumDuration < time.Millisecond || c.MaximumDuration > 5*time.Second {
		return nil, invalid
	}
	sessions, err := sessionpg.NewPasskeySessionService(pool, c.Session)
	if err != nil {
		return nil, invalid
	}
	return &PasskeyPreferenceReader{reader: PasswordMFAPreferenceReader{
		pool:            pool,
		authority:       preferenceReadAuthority{sessions: sessions, authorization: c.Authorization, clock: c.Clock, policyVersion: c.PolicyVersion},
		maximumDuration: c.MaximumDuration,
	}}, nil
}

// Read borrows the bearer for this invocation only. The exact current tenant,
// subject and revision-matched identity.i18n.get decision precede the bounded
// primary lookup. The original observation's exclusive deadline remains binding
// through disclosure or absence. Missing preferences return
// PreferenceNotFoundError; no fallback is persisted. Invalid input, denial and
// unavailable providers retain the existing typed, diagnostic-free errors.
func (r *PasskeyPreferenceReader) Read(ctx context.Context, bearer authentication.BearerCredential, key i18n.PreferenceKey) (i18n.Preference, error) {
	if r == nil {
		return i18n.Preference{}, i18n.PreferenceInputError{}
	}
	return r.reader.Read(ctx, bearer, key)
}

func (PasskeyPreferenceReaderConfig) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.PasskeyPreferenceReaderConfig(redacted)"))
}
func (PasskeyPreferenceReaderConfig) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (PasskeyPreferenceReaderConfig) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

func (PasskeyPreferenceReader) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.PasskeyPreferenceReader(redacted)"))
}
func (PasskeyPreferenceReader) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (PasskeyPreferenceReader) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
