//go:build integration

package postgres

import (
	"context"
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

// The complete native stored email-grant session is the fixture. Public
// delivery/consumption and browser cookie issuance remain Reference proof.
func TestMagicLinkPreferenceStoreSavesAndReplaysOriginalPreference(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()
	pool, config, password := preferenceFixture(t, ctx)
	credentials := preferenceMagicLinkWriteCredentials(t, ctx, pool, config)
	factory, err := NewMagicLinkPreferenceStoreFactory(pool, preferenceMagicLinkStoreConfig(config))
	if err != nil {
		t.Fatal("construct native magic-link preference factory", err)
	}
	store, err := factory.ForSession(credentials)
	if err != nil {
		t.Fatal(err)
	}
	var before string
	if err := pool.Raw().QueryRow(ctx, `SELECT record::text FROM locale_sessions.sessions WHERE session_id='locale-otp-session'`).Scan(&before); err != nil {
		t.Fatal(err)
	}
	key := i18n.PreferenceKey{TenantID: "locale-tenant", SubjectID: "locale-user"}
	first := i18n.PreferenceCommand{Key: key, Locale: "fi", ConsentNoticeVersion: 7, CommandID: "AQAAAAAAAAAAAAAAAAAAAA"}
	want, err := store.SetPreference(ctx, first)
	if err != nil || want.Locale != "fi" || want.Version != 1 || want.ConsentNoticeVersion != 7 {
		t.Fatal("native magic-link cookie and original synchronizer did not save locale after historical grant expiry", err)
	}
	second := i18n.PreferenceCommand{Key: key, Locale: "en", ExpectedVersion: 1, ConsentNoticeVersion: 7, CommandID: "AgAAAAAAAAAAAAAAAAAAAA"}
	if got, err := store.SetPreference(ctx, second); err != nil || got.Locale != "en" || got.Version != 2 {
		t.Fatal("magic-link preference did not advance exactly once", err)
	}
	restarted, err := NewMagicLinkPreferenceStore(pool, preferenceMagicLinkStoreConfig(config), credentials)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := restarted.SetPreference(ctx, first); err != nil || got != want {
		t.Fatal("magic-link exact replay followed the newer preference projection", err)
	}
	if got, err := restarted.GetPreference(ctx, key); err != nil || got.Locale != "en" || got.Version != 2 {
		t.Fatal("reconstructed magic-link writer lost the current durable preference", err)
	}
	third := i18n.PreferenceCommand{Key: key, Locale: "fi", ExpectedVersion: 2, ConsentNoticeVersion: 7, CommandID: "AwAAAAAAAAAAAAAAAAAAAA"}
	altered := first
	altered.Locale = "en"
	if got, err := restarted.SetPreference(ctx, altered); got != (i18n.Preference{}) || !errors.As(err, new(i18n.PreferenceConflictError)) {
		t.Fatal("altered same-command magic-link intent was accepted", err)
	}
	stale := third
	stale.ExpectedVersion = 0
	if _, err := restarted.SetPreference(ctx, stale); !errors.As(err, new(i18n.PreferenceConflictError)) {
		t.Fatal("stale preference version was admitted", err)
	}
	for name, selected := range map[string]bool{"password default": false, "OTP selection": true} {
		t.Run(name, func(t *testing.T) {
			var wrong *PreferenceStore
			var err error
			if selected {
				wrong, err = NewOTPPreferenceStore(pool, preferenceOTPStoreConfig(config), credentials)
			} else {
				wrong, err = NewPreferenceStore(pool, config, credentials)
			}
			if err != nil {
				t.Fatal(err)
			}
			if got, err := wrong.SetPreference(ctx, third); got != (i18n.Preference{}) || !errors.As(err, new(i18n.PreferenceDeniedError)) {
				t.Fatal("an unselected method implicitly admitted a magic-link mutation", err)
			}
		})
	}
	wrongMethod, err := NewMagicLinkPreferenceStore(pool, preferenceMagicLinkStoreConfig(config), password)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := wrongMethod.SetPreference(ctx, third); got != (i18n.Preference{}) || !errors.As(err, new(i18n.PreferenceDeniedError)) {
		t.Fatal("magic-link selection fell back to a password session", err)
	}
	wrongCSRF := credentials
	wrongCSRF.CSRF, _ = session.NewCSRFToken()
	denied, err := factory.ForSession(wrongCSRF)
	if err != nil {
		t.Fatal(err)
	}
	for _, cmd := range []i18n.PreferenceCommand{first, third} {
		if got, err := denied.SetPreference(ctx, cmd); got != (i18n.Preference{}) || !errors.As(err, new(i18n.PreferenceDeniedError)) {
			t.Fatal("magic-link mutation or replay omitted original synchronizer possession", err)
		}
	}
	t.Run("original observation expires before mutation", func(t *testing.T) {
		now := config.Clock.Now()
		selected := preferenceMagicLinkStoreConfig(config)
		selected.Session.Validation.Clock = &preferenceReadClock{Clock: config.Clock, values: []time.Time{now}}
		deadline := now.Add(20*time.Second - config.Session.Validation.ClockUncertainty)
		selected.Clock = &preferenceReadClock{Clock: config.Clock, values: []time.Time{now, deadline}}
		expired, err := NewMagicLinkPreferenceStore(pool, selected, credentials)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := expired.SetPreference(ctx, third); got != (i18n.Preference{}) || !errors.As(err, new(i18n.PreferenceDeniedError)) {
			t.Fatal("magic-link mutation renewed the original authority deadline", err)
		}
	})
	for name, control := range map[string]struct{ deny, reset string }{
		"revoked session":      {`UPDATE locale_sessions.sessions SET state='revoked' WHERE session_id='locale-otp-session'`, `UPDATE locale_sessions.sessions SET state='active' WHERE session_id='locale-otp-session'`},
		"changed family":       {`UPDATE locale_sessions.families SET version=2 WHERE family_id='locale-otp-family'`, `UPDATE locale_sessions.families SET version=1 WHERE family_id='locale-otp-family'`},
		"changed identifier":   {`UPDATE identity.identifiers SET version=2`, `UPDATE identity.identifiers SET version=1`},
		"changed verification": {`UPDATE identity.identifiers SET verification_version=2`, `UPDATE identity.identifiers SET verification_version=1`},
		"changed policy":       {`UPDATE authorization_subject_authorities SET version=2`, `UPDATE authorization_subject_authorities SET version=1`},
		"closed preference":    {`UPDATE identity_i18n.preferences SET closed=true`, `UPDATE identity_i18n.preferences SET closed=false`},
	} {
		t.Run(name, func(t *testing.T) {
			preferenceExec(t, ctx, pool, control.deny)
			defer preferenceExec(t, ctx, pool, control.reset)
			for _, cmd := range []i18n.PreferenceCommand{first, third} {
				if got, err := restarted.SetPreference(ctx, cmd); got != (i18n.Preference{}) || !errors.As(err, new(i18n.PreferenceDeniedError)) {
					t.Fatal("lost native magic-link authority admitted a mutation or replay", err)
				}
			}
		})
	}
	legacy, err := NewPreferenceStore(pool, config, password)
	if err != nil {
		t.Fatal(err)
	}
	third.CommandID = "BAAAAAAAAAAAAAAAAAAAAA"
	if got, err := legacy.SetPreference(ctx, third); err != nil || got.Locale != "fi" || got.Version != 3 {
		t.Fatal("magic-link selection changed the incumbent password writer", err)
	}
	preferenceExec(t, ctx, pool, `UPDATE identity.credential_references SET enabled=false`)
	fourth := i18n.PreferenceCommand{Key: key, Locale: "en", ExpectedVersion: 3, ConsentNoticeVersion: 7, CommandID: "BQAAAAAAAAAAAAAAAAAAAA"}
	if got, err := restarted.SetPreference(ctx, fourth); err != nil || got.Locale != "en" || got.Version != 4 {
		t.Fatal("native magic-link mutation depended on a password credential", err)
	}
	var after string
	if err := pool.Raw().QueryRow(ctx, `SELECT record::text FROM locale_sessions.sessions WHERE session_id='locale-otp-session'`).Scan(&after); err != nil || after != before {
		t.Fatal("locale mutations changed original magic-link authentication, authority, CSRF or lifetime", err)
	}
	var updates, audits, events int
	if err := pool.Raw().QueryRow(ctx, `SELECT (SELECT count(*) FROM identity_i18n.preference_updates), (SELECT count(*) FROM preference_test_audits WHERE outcome='committed'), (SELECT count(*) FROM preference_test_outbox)`).Scan(&updates, &audits, &events); err != nil || updates != 4 || audits != 4 || events != 4 {
		t.Fatal("magic-link mutations and replays lost existing mutation/audit/lifecycle atomicity", err)
	}
}

func TestMagicLinkPreferenceStoreRechecksOriginalEmailBeforeCommit(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()
	pool, config, _ := preferenceFixture(t, ctx)
	credentials := preferenceMagicLinkWriteCredentials(t, ctx, pool, config)
	store, err := NewMagicLinkPreferenceStore(pool, preferenceMagicLinkStoreConfig(config), credentials)
	if err != nil {
		t.Fatal(err)
	}
	store.commit = func(coordinator *kernel.Coordinator, work kernel.Work, result identity.CommandResult) (identity.CommandResult, error) {
		if _, err := work.Exec(ctx, `UPDATE identity.identifiers SET verification_version=2 WHERE tenant_id='locale-tenant' AND user_id='locale-user'`); err != nil {
			return identity.CommandResult{}, err
		}
		return coordinator.Commit(work, result)
	}
	command := i18n.PreferenceCommand{Key: i18n.PreferenceKey{TenantID: "locale-tenant", SubjectID: "locale-user"}, Locale: "fi", ConsentNoticeVersion: 7, CommandID: "AQAAAAAAAAAAAAAAAAAAAA"}
	if got, err := store.SetPreference(ctx, command); got != (i18n.Preference{}) || !errors.As(err, new(i18n.PreferenceDeniedError)) {
		t.Fatal("changed original verified-email authority committed the locale", err)
	}
	var preferences, updates, events int
	if err := pool.Raw().QueryRow(ctx, `SELECT (SELECT count(*) FROM identity_i18n.preferences), (SELECT count(*) FROM identity_i18n.preference_updates), (SELECT count(*) FROM preference_test_outbox)`).Scan(&preferences, &updates, &events); err != nil || preferences != 0 || updates != 0 || events != 0 {
		t.Fatal("failed original-email final check retained mutation effects", err)
	}
}

func TestMagicLinkPreferenceStoreReconcilesOriginalUnknownCommit(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()
	pool, config, _ := preferenceFixture(t, ctx)
	credentials := preferenceMagicLinkWriteCredentials(t, ctx, pool, config)
	store, err := NewMagicLinkPreferenceStore(pool, preferenceMagicLinkStoreConfig(config), credentials)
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
		t.Fatal("lost magic-link commit acknowledgement was not unknown", err)
	}
	restarted, err := NewMagicLinkPreferenceStore(pool, preferenceMagicLinkStoreConfig(config), credentials)
	if err != nil {
		t.Fatal(err)
	}
	second := i18n.PreferenceCommand{Key: key, Locale: "en", ExpectedVersion: 1, ConsentNoticeVersion: 7, CommandID: "AgAAAAAAAAAAAAAAAAAAAA"}
	if got, err := restarted.SetPreference(ctx, second); err != nil || got.Version != 2 {
		t.Fatal("new magic-link command could not follow committed unknown outcome", err)
	}
	want := i18n.Preference{TenantID: key.TenantID, SubjectID: key.SubjectID, Locale: "fi", Version: 1, ConsentNoticeVersion: 7}
	if got, err := restarted.SetPreference(ctx, first); err != nil || got != want {
		t.Fatal("magic-link unknown recovery changed the original committed preference", err)
	}
}

func preferenceMagicLinkStoreConfig(config PreferenceStoreConfig) MagicLinkPreferenceStoreConfig {
	return MagicLinkPreferenceStoreConfig{
		Supported: config.Supported, CurrentNoticeVersion: config.CurrentNoticeVersion,
		PolicyID: config.PolicyID, PolicyVersion: config.PolicyVersion, AuditRetentionVersion: config.AuditRetentionVersion,
		Authorization: config.Authorization, Clock: config.Clock, CSRFKey: config.CSRFKey,
		Coordinator: config.Coordinator, Audit: config.Audit, Lifecycle: config.Lifecycle,
		Session: sessionpg.MagicLinkSessionServiceConfig{Repository: config.Session.Repository, Validation: config.Session.Validation,
			Profile: sessionpg.MagicLinkAdmissionConfig{GlobalAuthorityID: config.Session.Profile.GlobalAuthorityID, PolicyNamespace: config.Session.Profile.PolicyNamespace, Audience: config.Session.Profile.Audience}},
	}
}

func preferenceMagicLinkWriteCredentials(t *testing.T, ctx context.Context, pool *database.Pool, config PreferenceStoreConfig) PreferenceCredentials {
	t.Helper()
	bearer := preferenceMagicLinkStoredSession(t, ctx, pool, config)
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
	if _, err := pool.Raw().Exec(ctx, `UPDATE locale_sessions.sessions SET record=jsonb_set(jsonb_set(record,'{Schema}','8'),'{CSRF}',$1::jsonb) WHERE session_id='locale-otp-session'`, string(payload)); err != nil {
		t.Fatal(err)
	}
	return PreferenceCredentials{Bearer: bearer, CSRF: csrf}
}
