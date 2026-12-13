//go:build integration

package postgres

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	authentication "github.com/faustbrian/go-authentication/v2"
	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/i18n"
)

func TestPasswordMFAPreferenceReaderUsesNativeScopedReadOnlyAuthority(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	pool, c, credentials := preferenceFixture(t, ctx)
	writer, err := NewPreferenceStore(pool, c, credentials)
	if err != nil {
		t.Fatal(err)
	}
	key := i18n.PreferenceKey{TenantID: "locale-tenant", SubjectID: "locale-user"}
	readerConfig := PasswordMFAPreferenceReaderConfig{Session: c.Session, Authorization: c.Authorization, Clock: c.Clock, PolicyVersion: c.PolicyVersion, MaximumDuration: time.Second}
	reader, err := NewPasswordMFAPreferenceReader(pool, readerConfig)
	if err != nil {
		t.Fatal("construct native password/MFA read-only owner", err)
	}
	for name, invalidate := range map[string]func(*PasswordMFAPreferenceReaderConfig){
		"missing policy":      func(c *PasswordMFAPreferenceReaderConfig) { c.Authorization = nil },
		"missing clock":       func(c *PasswordMFAPreferenceReaderConfig) { c.Clock = nil },
		"missing revision":    func(c *PasswordMFAPreferenceReaderConfig) { c.PolicyVersion = 0 },
		"unbounded duration":  func(c *PasswordMFAPreferenceReaderConfig) { c.MaximumDuration = 0 },
		"excessive duration":  func(c *PasswordMFAPreferenceReaderConfig) { c.MaximumDuration = 6 * time.Second },
		"nonpassword profile": func(c *PasswordMFAPreferenceReaderConfig) { c.Session.Profile.AuthenticationMethod = "oauth" },
	} {
		t.Run(name, func(t *testing.T) {
			invalid := readerConfig
			invalidate(&invalid)
			if got, err := NewPasswordMFAPreferenceReader(pool, invalid); got != nil || !errors.As(err, new(i18n.PreferenceInputError)) {
				t.Fatal("invalid native reader composition was accepted", err)
			}
		})
	}
	if got, err := reader.Read(ctx, credentials.Bearer, key); got != (i18n.Preference{}) || !errors.As(err, new(i18n.PreferenceNotFoundError)) {
		t.Fatal("absent durable preference became a fallback", err)
	}
	want, err := writer.SetPreference(ctx, i18n.PreferenceCommand{Key: key, Locale: "fi", ConsentNoticeVersion: 7, CommandID: "AQAAAAAAAAAAAAAAAAAAAA"})
	if err != nil {
		t.Fatal("persist original authenticated preference", err)
	}
	if got, err := reader.Read(ctx, credentials.Bearer, key); err != nil || got != want {
		t.Fatal("native reader did not return exact durable preference", err)
	}
	t.Run("original deadline after lookup", func(t *testing.T) {
		changed := readerConfig
		now := time.Now()
		changed.Clock = &preferenceReadClock{Clock: c.Clock, values: []time.Time{now, now, now.Add(time.Hour)}}
		current, err := NewPasswordMFAPreferenceReader(pool, changed)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := current.Read(ctx, credentials.Bearer, key); got != (i18n.Preference{}) || !errors.As(err, new(i18n.PreferenceDeniedError)) {
			t.Fatal("lookup disclosed preference after original observation expired", err)
		}
	})
	t.Run("caller cancellation", func(t *testing.T) {
		canceled, stop := context.WithCancel(ctx)
		stop()
		if got, err := reader.Read(canceled, credentials.Bearer, key); got != (i18n.Preference{}) || !errors.Is(err, context.Canceled) {
			t.Fatal("canceled read returned a preference", err)
		}
	})
	t.Run("nil context", func(t *testing.T) {
		if got, err := reader.Read(nil, credentials.Bearer, key); got != (i18n.Preference{}) || !errors.As(err, new(i18n.PreferenceInputError)) {
			t.Fatal("nil context reached native read", err)
		}
	})
	for name, target := range map[string]i18n.PreferenceKey{
		"foreign tenant":  {TenantID: "foreign", SubjectID: key.SubjectID},
		"foreign subject": {TenantID: key.TenantID, SubjectID: "foreign"},
	} {
		t.Run(name, func(t *testing.T) {
			if got, err := reader.Read(ctx, credentials.Bearer, target); got != (i18n.Preference{}) || !errors.As(err, new(i18n.PreferenceDeniedError)) {
				t.Fatal("reader disclosed a cross-scope preference", err)
			}
		})
	}
	if got, err := reader.Read(ctx, authentication.NewBearerCredential("invalid"), key); got != (i18n.Preference{}) || !errors.As(err, new(i18n.PreferenceDeniedError)) {
		t.Fatal("malformed bearer was not denied", err)
	}
	for name, change := range map[string]struct{ deny, reset string }{
		"session":                 {`UPDATE locale_sessions.sessions SET state='revoked'`, `UPDATE locale_sessions.sessions SET state='active'`},
		"credential":              {`UPDATE identity.credential_references SET enabled=false`, `UPDATE identity.credential_references SET enabled=true`},
		"authorization authority": {`UPDATE authorization_subject_authorities SET version=2`, `UPDATE authorization_subject_authorities SET version=1`},
		"user":                    {`UPDATE identity.users SET status='deleted'`, `UPDATE identity.users SET status='active'`},
		"closed preference":       {`UPDATE identity_i18n.preferences SET closed=true`, `UPDATE identity_i18n.preferences SET closed=false`},
	} {
		t.Run(name, func(t *testing.T) {
			preferenceExec(t, ctx, pool, change.deny)
			defer preferenceExec(t, ctx, pool, change.reset)
			if got, err := reader.Read(ctx, credentials.Bearer, key); got != (i18n.Preference{}) || !errors.As(err, new(i18n.PreferenceDeniedError)) {
				t.Fatal("current native authority denial disclosed stored preference", err)
			}
		})
	}
	t.Run("revision mismatch", func(t *testing.T) {
		changed := readerConfig
		changed.PolicyVersion++
		other, err := NewPasswordMFAPreferenceReader(pool, changed)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := other.Read(ctx, credentials.Bearer, key); got != (i18n.Preference{}) || !errors.As(err, new(i18n.PreferenceUnavailableError)) {
			t.Fatal("unmatched current policy revision disclosed preference", err)
		}
	})
	t.Run("invalid key", func(t *testing.T) {
		for _, subject := range []string{"", "with space", strings.Repeat("x", 129), string([]byte{0xff})} {
			if got, err := reader.Read(ctx, credentials.Bearer, i18n.PreferenceKey{TenantID: key.TenantID, SubjectID: identity.UserID(subject)}); got != (i18n.Preference{}) || !errors.As(err, new(i18n.PreferenceInputError)) {
				t.Fatal("invalid personal-data scope reached lookup", err)
			}
		}
	})
	var updates, audits, outbox int
	if err := pool.Raw().QueryRow(ctx, `SELECT (SELECT count(*) FROM identity_i18n.preference_updates), (SELECT count(*) FROM preference_test_audits), (SELECT count(*) FROM preference_test_outbox)`).Scan(&updates, &audits, &outbox); err != nil || updates != 1 || audits != 1 || outbox != 1 {
		t.Fatal("read-only use changed preference, audit or lifecycle history", err)
	}
}

type preferenceReadClock struct {
	clock.Clock
	values []time.Time
}

func (c *preferenceReadClock) Now() time.Time {
	now := c.values[0]
	if len(c.values) > 1 {
		c.values = c.values[1:]
	}
	return now
}
