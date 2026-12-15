//go:build integration

package postgres

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/i18n"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	database "github.com/faustbrian/go-postgres"
)

// The session owner's complete stored OTP/CSRF projection is the fixture. The
// public OTP Send/Signin and HTTP cookie journey belongs to Reference composition.
func TestOTPPreferenceStoreSavesAndReplaysOriginalPreference(t *testing.T) {
	for _, kind := range []identity.IdentifierKind{identity.IdentifierEmail, identity.IdentifierPhone} {
		t.Run(string(kind), func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
			defer cancel()
			pool, config, password := preferenceFixture(t, ctx)
			credentials := preferenceOTPWriteCredentials(t, ctx, pool, config, kind)
			store, err := newOTPPreferenceWriteFixture(pool, config, credentials)
			if err != nil {
				t.Fatal("construct explicitly selected native OTP preference writer", err)
			}
			key := i18n.PreferenceKey{TenantID: "locale-tenant", SubjectID: "locale-user"}
			command := func(id byte, expected uint64, locale string) i18n.PreferenceCommand {
				var raw [16]byte
				raw[0] = id
				return i18n.PreferenceCommand{Key: key, Locale: locale, ExpectedVersion: expected, ConsentNoticeVersion: 7, CommandID: identity.CommandID(base64.RawURLEncoding.EncodeToString(raw[:]))}
			}
			first := command(1, 0, "fi")
			want, err := store.SetPreference(ctx, first)
			if err != nil || want.Locale != "fi" || want.Version != 1 || want.ConsentNoticeVersion != 7 {
				t.Fatal("native OTP cookie and original synchronizer did not save locale", err)
			}
			if got, err := store.SetPreference(ctx, command(2, 1, "en")); err != nil || got.Locale != "en" || got.Version != 2 {
				t.Fatal("native OTP preference did not advance exactly once", err)
			}
			restarted, err := newOTPPreferenceWriteFixture(pool, config, credentials)
			if err != nil {
				t.Fatal(err)
			}
			if got, err := restarted.SetPreference(ctx, first); err != nil || got != want {
				t.Fatal("OTP exact replay followed the newer preference projection", err)
			}
			if got, err := restarted.GetPreference(ctx, key); err != nil || got.Locale != "en" || got.Version != 2 {
				t.Fatal("reconstructed OTP writer lost current durable locale", err)
			}
			if _, err := restarted.SetPreference(ctx, command(3, 0, "fi")); !errors.As(err, new(i18n.PreferenceConflictError)) {
				t.Fatal("stale preference version was admitted", err)
			}
			legacy, err := NewPreferenceStore(pool, config, password)
			if err != nil {
				t.Fatal(err)
			}
			if got, err := legacy.SetPreference(ctx, command(4, 2, "fi")); err != nil || got.Version != 3 || got.Locale != "fi" {
				t.Fatal("explicit OTP selection changed the existing password writer", err)
			}
			unselected, err := NewPreferenceStore(pool, config, credentials)
			if err != nil {
				t.Fatal(err)
			}
			if got, err := unselected.SetPreference(ctx, command(5, 3, "en")); got != (i18n.Preference{}) || !errors.As(err, new(i18n.PreferenceDeniedError)) {
				t.Fatal("password default implicitly selected OTP mutation", err)
			}
			wrongCSRF := credentials
			wrongCSRF.CSRF, _ = session.NewCSRFToken()
			denied, err := newOTPPreferenceWriteFixture(pool, config, wrongCSRF)
			if err != nil {
				t.Fatal(err)
			}
			if got, err := denied.SetPreference(ctx, first); got != (i18n.Preference{}) || !errors.As(err, new(i18n.PreferenceDeniedError)) {
				t.Fatal("OTP replay omitted original synchronizer possession", err)
			}
			t.Run("password is not selected OTP authority", func(t *testing.T) {
				wrongMethod, err := newOTPPreferenceWriteFixture(pool, config, password)
				if err != nil {
					t.Fatal(err)
				}
				if got, err := wrongMethod.SetPreference(ctx, command(5, 3, "en")); got != (i18n.Preference{}) || !errors.As(err, new(i18n.PreferenceDeniedError)) {
					t.Fatal("OTP owner substituted a password session", err)
				}
			})
			t.Run("original observation expires before mutation", func(t *testing.T) {
				now := config.Clock.Now()
				selected := preferenceOTPStoreConfig(config)
				selected.Session.Validation.Clock = &preferenceReadClock{Clock: config.Clock, values: []time.Time{now}}
				deadline := now.Add(20*time.Second - config.Session.Validation.ClockUncertainty)
				selected.Clock = &preferenceReadClock{Clock: config.Clock, values: []time.Time{now, deadline}}
				expired, err := NewOTPPreferenceStore(pool, selected, credentials)
				if err != nil {
					t.Fatal(err)
				}
				if got, err := expired.SetPreference(ctx, command(5, 3, "en")); got != (i18n.Preference{}) || !errors.As(err, new(i18n.PreferenceDeniedError)) {
					t.Fatal("native OTP preference write renewed expired original authority", err)
				}
			})
			for name, control := range map[string]struct{ deny, reset string }{
				"revoked session":     {`UPDATE locale_sessions.sessions SET state='revoked' WHERE session_id='locale-otp-session'`, `UPDATE locale_sessions.sessions SET state='active' WHERE session_id='locale-otp-session'`},
				"stale identifier":    {`UPDATE identity.identifiers SET version=2`, `UPDATE identity.identifiers SET version=1`},
				"stale verification":  {`UPDATE identity.identifiers SET verification_version=2`, `UPDATE identity.identifiers SET verification_version=1`},
				"stale authorization": {`UPDATE authorization_subject_authorities SET version=2`, `UPDATE authorization_subject_authorities SET version=1`},
			} {
				t.Run(name, func(t *testing.T) {
					preferenceExec(t, ctx, pool, control.deny)
					defer preferenceExec(t, ctx, pool, control.reset)
					for _, input := range []i18n.PreferenceCommand{first, command(5, 3, "en")} {
						if got, err := restarted.SetPreference(ctx, input); got != (i18n.Preference{}) || !errors.As(err, new(i18n.PreferenceDeniedError)) {
							t.Fatal("inactive or stale native OTP authority admitted a write or replay", err)
						}
					}
				})
			}
			preferenceExec(t, ctx, pool, `UPDATE identity.credential_references SET enabled=false`)
			if got, err := restarted.SetPreference(ctx, command(5, 3, "en")); err != nil || got.Locale != "en" || got.Version != 4 {
				t.Fatal("native OTP write depended on a password credential", err)
			}
			var updates, audits, events int
			if err := pool.Raw().QueryRow(ctx, `SELECT (SELECT count(*) FROM identity_i18n.preference_updates), (SELECT count(*) FROM preference_test_audits WHERE outcome='committed'), (SELECT count(*) FROM preference_test_outbox)`).Scan(&updates, &audits, &events); err != nil || updates != 4 || audits != 4 || events != 4 {
				t.Fatal("OTP writes/replays did not retain existing mutation/audit/lifecycle atomicity", err)
			}
		})
	}
}

func TestOTPPreferenceStoreReconcilesOriginalUnknownCommit(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()
	pool, config, _ := preferenceFixture(t, ctx)
	credentials := preferenceOTPWriteCredentials(t, ctx, pool, config, identity.IdentifierPhone)
	store, err := newOTPPreferenceWriteFixture(pool, config, credentials)
	if err != nil {
		t.Fatal(err)
	}
	store.commit = func(coordinator *kernel.Coordinator, work kernel.Work, result identity.CommandResult) (identity.CommandResult, error) {
		committed, err := coordinator.Commit(work, result)
		if err != nil || committed.Outcome != identity.CommitOutcomeCommitted {
			return committed, err
		}
		return identity.CommandResult{Binding: committed.Binding, Outcome: identity.CommitOutcomeUnknown, Feature: committed.Feature}, identity.UnknownCommitError{CommandID: committed.Binding.CommandID}
	}
	key := i18n.PreferenceKey{TenantID: "locale-tenant", SubjectID: "locale-user"}
	first := i18n.PreferenceCommand{Key: key, Locale: "fi", ConsentNoticeVersion: 7, CommandID: "AQAAAAAAAAAAAAAAAAAAAA"}
	if _, err := store.SetPreference(ctx, first); !errors.As(err, new(i18n.PreferenceOutcomeUnknownError)) {
		t.Fatal("lost native OTP commit acknowledgement was not unknown", err)
	}
	restarted, err := newOTPPreferenceWriteFixture(pool, config, credentials)
	if err != nil {
		t.Fatal(err)
	}
	second := i18n.PreferenceCommand{Key: key, Locale: "en", ExpectedVersion: 1, ConsentNoticeVersion: 7, CommandID: "AgAAAAAAAAAAAAAAAAAAAA"}
	if got, err := restarted.SetPreference(ctx, second); err != nil || got.Version != 2 {
		t.Fatal("new native OTP command could not follow committed unknown outcome", err)
	}
	want := i18n.Preference{TenantID: key.TenantID, SubjectID: key.SubjectID, Locale: "fi", Version: 1, ConsentNoticeVersion: 7}
	if got, err := restarted.SetPreference(ctx, first); err != nil || got != want {
		t.Fatal("OTP unknown recovery changed the original committed preference", err)
	}
}

func newOTPPreferenceWriteFixture(pool *database.Pool, config PreferenceStoreConfig, credentials PreferenceCredentials) (*PreferenceStore, error) {
	return NewOTPPreferenceStore(pool, preferenceOTPStoreConfig(config), credentials)
}

func preferenceOTPStoreConfig(config PreferenceStoreConfig) OTPPreferenceStoreConfig {
	return OTPPreferenceStoreConfig{
		Supported: config.Supported, CurrentNoticeVersion: config.CurrentNoticeVersion,
		PolicyID: config.PolicyID, PolicyVersion: config.PolicyVersion, AuditRetentionVersion: config.AuditRetentionVersion,
		Authorization: config.Authorization, Clock: config.Clock, CSRFKey: config.CSRFKey,
		Coordinator: config.Coordinator, Audit: config.Audit, Lifecycle: config.Lifecycle, Session: preferenceOTPConfig(config),
	}
}

func preferenceOTPWriteCredentials(t *testing.T, ctx context.Context, pool *database.Pool, config PreferenceStoreConfig, kind identity.IdentifierKind) PreferenceCredentials {
	t.Helper()
	bearer := preferenceOTPStoredSession(t, ctx, pool, config, kind)
	csrf, err := session.NewCSRFToken()
	if err != nil {
		t.Fatal(err)
	}
	state, err := csrf.Digest(config.CSRFKey, session.CSRFBinding{TenantID: "locale-tenant", SessionID: "locale-otp-session", SessionVersion: 1})
	if err != nil {
		t.Fatal(err)
	}
	bindings, _ := state.Bindings()
	payload, err := json.Marshal(bindings)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Raw().Exec(ctx, `UPDATE locale_sessions.sessions SET record=jsonb_set(jsonb_set(record,'{Schema}','4'),'{CSRF}',$1::jsonb) WHERE session_id='locale-otp-session'`, string(payload)); err != nil {
		t.Fatal(err)
	}
	return PreferenceCredentials{Bearer: bearer, CSRF: csrf}
}

func preferenceOTPConfig(config PreferenceStoreConfig) sessionpg.OTPSessionServiceConfig {
	return sessionpg.OTPSessionServiceConfig{Repository: config.Session.Repository, Validation: config.Session.Validation,
		Profile: sessionpg.OTPAdmissionConfig{GlobalAuthorityID: config.Session.Profile.GlobalAuthorityID, PolicyNamespace: config.Session.Profile.PolicyNamespace, Audience: config.Session.Profile.Audience}}
}
