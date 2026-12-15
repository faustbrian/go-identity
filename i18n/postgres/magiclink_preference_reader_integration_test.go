//go:build integration

package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	authentication "github.com/faustbrian/go-authentication/v2"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/i18n"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	database "github.com/faustbrian/go-postgres"
)

// This proves read admission against native primary authority using a complete
// stored magic-link record. It does not prove delivery, one-use consumption or
// public browser-cookie issuance. The original verified-email owner is real.
func TestMagicLinkPreferenceReaderUsesNativeScopedReadOnlyAuthority(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	pool, c, password := preferenceFixture(t, ctx)
	bearer := preferenceMagicLinkStoredSession(t, ctx, pool, c)
	config := MagicLinkPreferenceReaderConfig{
		Session: sessionpg.MagicLinkSessionServiceConfig{Repository: c.Session.Repository, Validation: c.Session.Validation,
			Profile: sessionpg.MagicLinkAdmissionConfig{GlobalAuthorityID: c.Session.Profile.GlobalAuthorityID, PolicyNamespace: c.Session.Profile.PolicyNamespace, Audience: c.Session.Profile.Audience}},
		Authorization: c.Authorization, Clock: c.Clock, PolicyVersion: c.PolicyVersion, MaximumDuration: time.Second,
	}
	reader, err := NewMagicLinkPreferenceReader(pool, config)
	if err != nil {
		t.Fatal("construct native magic-link read-only owner", err)
	}
	key := i18n.PreferenceKey{TenantID: "locale-tenant", SubjectID: "locale-user"}
	var before string
	if err := pool.Raw().QueryRow(ctx, `SELECT record::text FROM locale_sessions.sessions WHERE tenant_id='locale-tenant' AND session_id='locale-otp-session'`).Scan(&before); err != nil {
		t.Fatal(err)
	}
	if got, err := reader.Read(ctx, bearer, key); got != (i18n.Preference{}) || !errors.As(err, new(i18n.PreferenceNotFoundError)) {
		t.Fatal("absent durable preference became a fallback", err)
	}
	assertExpired := func(t *testing.T) {
		t.Helper()
		changed := config
		now := c.Clock.Now()
		changed.Session.Validation.Clock = &preferenceReadClock{Clock: c.Clock, values: []time.Time{now}}
		deadline := now.Add(20*time.Second - c.Session.Validation.ClockUncertainty)
		changed.Clock = &preferenceReadClock{Clock: c.Clock, values: []time.Time{now, now, deadline}}
		current, err := NewMagicLinkPreferenceReader(pool, changed)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := current.Read(ctx, bearer, key); got != (i18n.Preference{}) || !errors.As(err, new(i18n.PreferenceDeniedError)) {
			t.Fatal("lookup disclosed a result after original authority expired", err)
		}
	}
	t.Run("original deadline with absent preference", assertExpired)
	writer, err := NewPreferenceStore(pool, c, password)
	if err != nil {
		t.Fatal(err)
	}
	want, err := writer.SetPreference(ctx, i18n.PreferenceCommand{Key: key, Locale: "fi", ConsentNoticeVersion: 7, CommandID: "AQAAAAAAAAAAAAAAAAAAAA"})
	if err != nil {
		t.Fatal("persist original authenticated preference", err)
	}
	if got, err := reader.Read(ctx, bearer, key); err != nil || got != want {
		t.Fatal("magic-link reader did not return exact durable preference after historical grant expiry", err)
	}
	t.Run("original deadline after lookup", assertExpired)
	t.Run("reconstructed reader", func(t *testing.T) {
		restarted, err := NewMagicLinkPreferenceReader(pool, config)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := restarted.Read(ctx, bearer, key); err != nil || got != want {
			t.Fatal("reconstructed reader lost durable preference", err)
		}
	})
	t.Run("password is not magic-link", func(t *testing.T) {
		if got, err := reader.Read(ctx, password.Bearer, key); got != (i18n.Preference{}) || !errors.As(err, new(i18n.PreferenceDeniedError)) {
			t.Fatal("magic-link owner implicitly admitted password", err)
		}
	})
	t.Run("magic-link is not OTP", func(t *testing.T) {
		otp, err := NewOTPPreferenceReader(pool, OTPPreferenceReaderConfig{Session: sessionpg.OTPSessionServiceConfig{Repository: c.Session.Repository, Validation: c.Session.Validation, Profile: sessionpg.OTPAdmissionConfig(config.Session.Profile)}, Authorization: c.Authorization, Clock: c.Clock, PolicyVersion: c.PolicyVersion, MaximumDuration: time.Second})
		if err != nil {
			t.Fatal(err)
		}
		if got, err := otp.Read(ctx, bearer, key); got != (i18n.Preference{}) || !errors.As(err, new(i18n.PreferenceDeniedError)) {
			t.Fatal("OTP owner implicitly admitted magic-link", err)
		}
	})
	t.Run("magic-link is not password", func(t *testing.T) {
		legacy, err := NewPreferenceStore(pool, c, PreferenceCredentials{Bearer: bearer, CSRF: password.CSRF})
		if err != nil {
			t.Fatal(err)
		}
		if got, err := legacy.GetPreference(ctx, key); got != (i18n.Preference{}) || !errors.As(err, new(i18n.PreferenceDeniedError)) {
			t.Fatal("password-only preference owner implicitly admitted magic-link", err)
		}
	})
	t.Run("disabled password credential does not revoke magic-link", func(t *testing.T) {
		preferenceExec(t, ctx, pool, `UPDATE identity.credential_references SET enabled=false`)
		defer preferenceExec(t, ctx, pool, `UPDATE identity.credential_references SET enabled=true`)
		if got, err := reader.Read(ctx, bearer, key); err != nil || got != want {
			t.Fatal("magic-link locale read depended on a password credential", err)
		}
	})
	for name, invalidate := range map[string]func(*MagicLinkPreferenceReaderConfig){
		"missing policy":     func(c *MagicLinkPreferenceReaderConfig) { c.Authorization = nil },
		"missing clock":      func(c *MagicLinkPreferenceReaderConfig) { c.Clock = nil },
		"missing revision":   func(c *MagicLinkPreferenceReaderConfig) { c.PolicyVersion = 0 },
		"unbounded duration": func(c *MagicLinkPreferenceReaderConfig) { c.MaximumDuration = 0 },
		"excessive duration": func(c *MagicLinkPreferenceReaderConfig) { c.MaximumDuration = 6 * time.Second },
		"foreign audience":   func(c *MagicLinkPreferenceReaderConfig) { c.Session.Profile.Audience = "foreign" },
	} {
		t.Run(name, func(t *testing.T) {
			invalid := config
			invalidate(&invalid)
			if got, err := NewMagicLinkPreferenceReader(pool, invalid); got != nil || !errors.As(err, new(i18n.PreferenceInputError)) {
				t.Fatal("invalid native magic-link composition accepted", err)
			}
		})
	}
	t.Run("caller cancellation", func(t *testing.T) {
		canceled, stop := context.WithCancel(ctx)
		stop()
		if got, err := reader.Read(canceled, bearer, key); got != (i18n.Preference{}) || !errors.Is(err, context.Canceled) {
			t.Fatal("canceled read returned a preference", err)
		}
	})
	t.Run("nil context", func(t *testing.T) {
		if got, err := reader.Read(nil, bearer, key); got != (i18n.Preference{}) || !errors.As(err, new(i18n.PreferenceInputError)) {
			t.Fatal("nil context reached native magic-link read", err)
		}
	})
	for name, target := range map[string]i18n.PreferenceKey{
		"foreign tenant":  {TenantID: "foreign", SubjectID: key.SubjectID},
		"foreign subject": {TenantID: key.TenantID, SubjectID: "foreign"},
	} {
		t.Run(name, func(t *testing.T) {
			if got, err := reader.Read(ctx, bearer, target); got != (i18n.Preference{}) || !errors.As(err, new(i18n.PreferenceDeniedError)) {
				t.Fatal("reader disclosed a cross-scope preference", err)
			}
		})
	}
	if got, err := reader.Read(ctx, authentication.NewBearerCredential("invalid"), key); got != (i18n.Preference{}) || !errors.As(err, new(i18n.PreferenceDeniedError)) {
		t.Fatal("malformed bearer was not denied", err)
	}
	for name, change := range map[string]struct{ deny, reset string }{
		"session":                 {`UPDATE locale_sessions.sessions SET state='revoked' WHERE session_id='locale-otp-session'`, `UPDATE locale_sessions.sessions SET state='active' WHERE session_id='locale-otp-session'`},
		"family":                  {`UPDATE locale_sessions.families SET version=2 WHERE family_id='locale-otp-family'`, `UPDATE locale_sessions.families SET version=1 WHERE family_id='locale-otp-family'`},
		"identifier":              {`UPDATE identity.identifiers SET version=2`, `UPDATE identity.identifiers SET version=1`},
		"verification":            {`UPDATE identity.identifiers SET verification_version=2`, `UPDATE identity.identifiers SET verification_version=1`},
		"credential epoch":        {`UPDATE identity.users SET credential_version=2`, `UPDATE identity.users SET credential_version=1`},
		"authorization authority": {`UPDATE authorization_subject_authorities SET version=2`, `UPDATE authorization_subject_authorities SET version=1`},
		"user":                    {`UPDATE identity.users SET status='deleted'`, `UPDATE identity.users SET status='active'`},
		"closed preference":       {`UPDATE identity_i18n.preferences SET closed=true`, `UPDATE identity_i18n.preferences SET closed=false`},
	} {
		t.Run(name, func(t *testing.T) {
			preferenceExec(t, ctx, pool, change.deny)
			defer preferenceExec(t, ctx, pool, change.reset)
			if got, err := reader.Read(ctx, bearer, key); got != (i18n.Preference{}) || !errors.As(err, new(i18n.PreferenceDeniedError)) {
				t.Fatal("current native magic-link authority denial disclosed stored preference", err)
			}
		})
	}
	t.Run("revision mismatch", func(t *testing.T) {
		changed := config
		changed.PolicyVersion++
		other, err := NewMagicLinkPreferenceReader(pool, changed)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := other.Read(ctx, bearer, key); got != (i18n.Preference{}) || !errors.As(err, new(i18n.PreferenceUnavailableError)) {
			t.Fatal("unmatched current policy revision disclosed preference", err)
		}
	})
	t.Run("invalid key", func(t *testing.T) {
		for _, subject := range []string{"", "with space", strings.Repeat("x", 129), string([]byte{0xff})} {
			if got, err := reader.Read(ctx, bearer, i18n.PreferenceKey{TenantID: key.TenantID, SubjectID: identity.UserID(subject)}); got != (i18n.Preference{}) || !errors.As(err, new(i18n.PreferenceInputError)) {
				t.Fatal("invalid personal-data scope reached lookup", err)
			}
		}
	})
	var after string
	if err := pool.Raw().QueryRow(ctx, `SELECT record::text FROM locale_sessions.sessions WHERE tenant_id='locale-tenant' AND session_id='locale-otp-session'`).Scan(&after); err != nil || after != before {
		t.Fatal("locale reads changed original session/provenance", err)
	}
	var updates, audits, outbox int
	if err := pool.Raw().QueryRow(ctx, `SELECT (SELECT count(*) FROM identity_i18n.preference_updates), (SELECT count(*) FROM preference_test_audits), (SELECT count(*) FROM preference_test_outbox)`).Scan(&updates, &audits, &outbox); err != nil || updates != 1 || audits != 1 || outbox != 1 {
		t.Fatal("read-only use changed preference, audit or lifecycle history", err)
	}
}

func preferenceMagicLinkStoredSession(t *testing.T, ctx context.Context, pool *database.Pool, c PreferenceStoreConfig) authentication.BearerCredential {
	t.Helper()
	// Reuse existing verified-email/session fixture allocation, not an issuance
	// engine. Replace the complete fixture provenance before any MagicLink read.
	bearer := preferenceOTPStoredSession(t, ctx, pool, c, identity.IdentifierEmail)
	for _, source := range []migrations.Source{
		sessionpg.CredentialContinuationMigrationSource{Schema: "locale_sessions", Version: 33},
		sessionpg.MagicLinkMigrationSource{Schema: "locale_sessions", Version: 34},
	} {
		history, err := source.Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, step := range history {
			preferenceExec(t, ctx, pool, step.UpSQL())
		}
	}
	repository, err := sessionpg.NewRepository(pool, c.Session.Repository)
	if err != nil {
		t.Fatal(err)
	}
	stored, err := repository.Get(ctx, "locale-tenant", "locale-otp-session")
	if err != nil {
		t.Fatal(err)
	}
	spec, err := stored.Session.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	original, err := stored.Session.OTPAuthentication().Bindings()
	if err != nil {
		t.Fatal(err)
	}
	metadata := session.MagicLinkAuthenticationSpec{CommandID: original.CommandID, RequestCommandID: original.SendCommandID, CapabilityID: "original-magic-link-grant", IdentifierID: original.IdentifierID, IdentifierVersion: original.IdentifierVersion, VerificationVersion: original.VerificationVersion, AuthenticatedAt: original.AuthenticatedAt, ValidUntil: original.ValidUntil}
	magic, err := session.NewMagicLinkAuthentication(metadata)
	if err != nil {
		t.Fatal(err)
	}
	spec.Authentication = session.AuthenticationMetadata{Kind: session.AuthenticationMagicLink}
	if _, err := session.NewSessionWithMagicLink(spec, magic); err != nil {
		t.Fatal("complete magic-link fixture", err)
	}
	remember, _ := spec.Remember.Bindings()
	vector, _ := spec.Authority.Bindings()
	payload, err := json.Marshal(map[string]any{"Schema": 7, "SessionID": spec.SessionID, "FamilyID": spec.FamilyID, "TenantID": spec.TenantID, "UserID": spec.UserID, "Audience": spec.Audience, "Version": spec.Version, "FamilyVersion": spec.FamilyVersion, "Remember": remember, "Authority": vector, "Lookup": spec.Lookup, "Authentication": spec.Authentication, "IssuedAt": spec.IssuedAt, "LastActivityAt": spec.LastActivityAt, "MagicLink": metadata})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Raw().Exec(ctx, `UPDATE locale_sessions.sessions SET record=$1::jsonb WHERE tenant_id='locale-tenant' AND session_id='locale-otp-session'`, payload); err != nil {
		t.Fatal("persist complete magic-link fixture", err)
	}
	return bearer
}
