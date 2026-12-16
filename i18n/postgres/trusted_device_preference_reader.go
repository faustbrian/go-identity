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

// TrustedDevicePreferenceReaderConfig selects only the native completed
// password/device-use session reader. Session supplies its password profile,
// primary repository and validation budgets; it does not select ordinary
// password or completed MFA sessions. Authorization and Clock are borrowed
// concurrent-safe dependencies. PolicyVersion selects the current locale-read
// decision. MaximumDuration bounds the whole read and must be 1ms..5s.
type TrustedDevicePreferenceReaderConfig struct {
	Session         sessionpg.SessionServiceConfig
	Authorization   authorization.Service
	Clock           clock.Clock
	PolicyVersion   uint64
	MaximumDuration time.Duration
}

// TrustedDevicePreferenceReader reads the exact current subject's durable
// locale through a real native trusted-device-issued password session, never
// through the device credential alone. The native session owner retains
// current account, credential, factor and session authority; historical device
// metadata grants no fresh MFA or reauthentication authority. The borrowed
// primary pool and configured dependencies must outlive concurrent Read calls.
// It owns no credentials, cache, goroutines or write/lifecycle participants.
type TrustedDevicePreferenceReader struct {
	// Retain the existing exact-subject, original-deadline disclosure loop;
	// only the native session admission selection differs.
	reader PasswordMFAPreferenceReader
}

// NewTrustedDevicePreferenceReader validates native composition without IO.
// Install the selected session/password/factor histories and preference schema
// first. Ordinary session revocation and changed factor authority deny reads.
// Device credential revocation prevents future suppression; it is not session
// revocation. These semantics remain owned by the native session reader, not
// a parallel locale policy. Existing preference writers remain unchanged.
func NewTrustedDevicePreferenceReader(pool *database.Pool, c TrustedDevicePreferenceReaderConfig) (*TrustedDevicePreferenceReader, error) {
	invalid := i18n.PreferenceInputError{}
	if pool == nil || pool.Raw() == nil || nilPreferenceDependency(c.Authorization) || nilPreferenceDependency(c.Clock) || c.PolicyVersion == 0 || c.MaximumDuration < time.Millisecond || c.MaximumDuration > 5*time.Second {
		return nil, invalid
	}
	profile := c.Session.Profile
	sessions, err := sessionpg.NewSelectedSessionService(pool, sessionpg.SelectedSessionServiceConfig{
		Repository: c.Session.Repository,
		Validation: c.Session.Validation,
		Admission: sessionpg.SelectedSessionAdmissionConfig{
			TrustedDevicePassword: &profile,
		},
	})
	if err != nil {
		return nil, invalid
	}
	return &TrustedDevicePreferenceReader{reader: PasswordMFAPreferenceReader{
		pool:            pool,
		authority:       preferenceReadAuthority{sessions: sessions, authorization: c.Authorization, clock: c.Clock, policyVersion: c.PolicyVersion},
		maximumDuration: c.MaximumDuration,
	}}, nil
}

// Read borrows the actual session bearer for this invocation only. The exact
// current tenant, subject and revision-matched identity.i18n.get decision
// precede the bounded primary lookup. The original observation's exclusive
// deadline remains authoritative through disclosure or absence; the historical
// device-check expiry does not replace the ordinary session lifetime. Missing
// preferences return PreferenceNotFoundError, never a persisted fallback.
// Typed errors disclose no credentials or provider diagnostics.
func (r *TrustedDevicePreferenceReader) Read(ctx context.Context, bearer authentication.BearerCredential, key i18n.PreferenceKey) (i18n.Preference, error) {
	if r == nil {
		return i18n.Preference{}, i18n.PreferenceInputError{}
	}
	return r.reader.Read(ctx, bearer, key)
}

func (TrustedDevicePreferenceReaderConfig) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.TrustedDevicePreferenceReaderConfig(redacted)"))
}
func (TrustedDevicePreferenceReaderConfig) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (TrustedDevicePreferenceReaderConfig) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

func (TrustedDevicePreferenceReader) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.TrustedDevicePreferenceReader(redacted)"))
}
func (TrustedDevicePreferenceReader) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (TrustedDevicePreferenceReader) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
