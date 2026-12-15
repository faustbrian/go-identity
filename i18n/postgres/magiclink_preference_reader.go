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

// MagicLinkPreferenceReaderConfig selects only the native single-factor
// magic-link session reader, including its original verified-email authority.
// It grants no mutation authority. Authorization and Clock are borrowed
// concurrent-safe dependencies; PolicyVersion selects the current locale-read
// decision. MaximumDuration bounds the whole read and must be 1ms..5s.
type MagicLinkPreferenceReaderConfig struct {
	Session         sessionpg.MagicLinkSessionServiceConfig
	Authorization   authorization.Service
	Clock           clock.Clock
	PolicyVersion   uint64
	MaximumDuration time.Duration
}

// MagicLinkPreferenceReader reads the exact current subject's durable locale
// through native magic-link session authority. Password, OTP, completed MFA and
// other methods remain unselected. The borrowed primary pool and configured
// dependencies must outlive concurrent Read calls. It owns no credentials,
// resources, goroutines, cache or write/lifecycle participants.
type MagicLinkPreferenceReader struct {
	// Admission is magic-link-only; reuse the existing disclosure loop to keep
	// its original-deadline, exact-subject and personal-data checks unchanged.
	reader PasswordMFAPreferenceReader
}

// NewMagicLinkPreferenceReader validates native composition without IO. Install
// the selected identity/identifier, authorization, session magic-link and
// preference histories first. The native session owner checks the original
// verified email and current authority; historical metadata is not proof.
// Missing or changed authority denies without falling back to another method.
// The existing preference writers and lifecycle Work participants are unchanged.
func NewMagicLinkPreferenceReader(pool *database.Pool, c MagicLinkPreferenceReaderConfig) (*MagicLinkPreferenceReader, error) {
	invalid := i18n.PreferenceInputError{}
	if pool == nil || pool.Raw() == nil || nilPreferenceDependency(c.Authorization) || nilPreferenceDependency(c.Clock) || c.PolicyVersion == 0 || c.MaximumDuration < time.Millisecond || c.MaximumDuration > 5*time.Second {
		return nil, invalid
	}
	sessions, err := sessionpg.NewMagicLinkSessionService(pool, c.Session)
	if err != nil {
		return nil, invalid
	}
	return &MagicLinkPreferenceReader{reader: PasswordMFAPreferenceReader{
		pool:            pool,
		authority:       preferenceReadAuthority{sessions: sessions, authorization: c.Authorization, clock: c.Clock, policyVersion: c.PolicyVersion},
		maximumDuration: c.MaximumDuration,
	}}, nil
}

// Read borrows the original bearer for this invocation only. The exact current
// tenant, subject and revision-matched identity.i18n.get decision precede the
// bounded primary lookup. The session owner's original exclusive deadline
// remains binding through disclosure or absence; historical grant expiry does
// not replace it. Missing preferences return PreferenceNotFoundError, never a
// persisted fallback. Typed errors disclose no credentials/provider diagnostics.
func (r *MagicLinkPreferenceReader) Read(ctx context.Context, bearer authentication.BearerCredential, key i18n.PreferenceKey) (i18n.Preference, error) {
	if r == nil {
		return i18n.Preference{}, i18n.PreferenceInputError{}
	}
	return r.reader.Read(ctx, bearer, key)
}

func (MagicLinkPreferenceReaderConfig) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.MagicLinkPreferenceReaderConfig(redacted)"))
}
func (MagicLinkPreferenceReaderConfig) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (MagicLinkPreferenceReaderConfig) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

func (MagicLinkPreferenceReader) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.MagicLinkPreferenceReader(redacted)"))
}
func (MagicLinkPreferenceReader) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (MagicLinkPreferenceReader) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
