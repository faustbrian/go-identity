//go:build integration

package postgres

import (
	"context"
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/i18n"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	database "github.com/faustbrian/go-postgres"
)

func newOAuthPreferenceWriteFixture(pool *database.Pool, c PreferenceStoreConfig, credentials PreferenceCredentials) (*PreferenceStore, error) {
	profile := c.Session.Profile
	profile.AuthenticationMethod, profile.CredentialKind, profile.CredentialOwner = "oauth", identity.CredentialProvider, "identity/oauth"
	c.Session.Profile = profile
	return NewOAuthPreferenceStore(pool, OAuthPreferenceStoreConfig(c), credentials)
}

func TestOAuthPreferenceStoreSavesAndReplaysOriginalPreference(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()
	pool, c, password := preferenceFixture(t, ctx)
	credentials := preferenceOAuthWriteCredentials(t, ctx, pool, c, password)
	store, err := newOAuthPreferenceWriteFixture(pool, c, credentials)
	if err != nil {
		t.Fatal(err)
	}
	var before string
	if err := pool.Raw().QueryRow(ctx, "SELECT record::text FROM locale_sessions.sessions WHERE session_id='locale-oauth-session'").Scan(&before); err != nil {
		t.Fatal(err)
	}
	key := i18n.PreferenceKey{TenantID: "locale-tenant", SubjectID: "locale-user"}
	first := i18n.PreferenceCommand{Key: key, Locale: "fi", ConsentNoticeVersion: 7, CommandID: "AgAAAAAAAAAAAAAAAAAAAA"}
	want, err := store.SetPreference(ctx, first)
	if err != nil || want.Locale != "fi" || want.Version != 1 || want.ConsentNoticeVersion != 7 {
		t.Fatal("native OAuth cookie and original CSRF did not save locale", err)
	}
	second := i18n.PreferenceCommand{Key: key, Locale: "en", ExpectedVersion: 1, ConsentNoticeVersion: 7, CommandID: "AwAAAAAAAAAAAAAAAAAAAA"}
	if got, err := store.SetPreference(ctx, second); err != nil || got.Locale != "en" || got.Version != 2 {
		t.Fatal("OAuth save did not advance exactly once", err)
	}
	restarted, err := newOAuthPreferenceWriteFixture(pool, c, credentials)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := restarted.SetPreference(ctx, first); err != nil || got != want {
		t.Fatal("exact OAuth replay followed the newer preference", err)
	}
	if got, err := restarted.GetPreference(ctx, key); err != nil || got.Locale != "en" || got.Version != 2 {
		t.Fatal("OAuth writer lost current durable preference", err)
	}
	third := i18n.PreferenceCommand{Key: key, Locale: "fi", ExpectedVersion: 2, ConsentNoticeVersion: 7, CommandID: "BAAAAAAAAAAAAAAAAAAAAA"}
	altered := first
	altered.Locale = "en"
	if _, err := restarted.SetPreference(ctx, altered); !errors.As(err, new(i18n.PreferenceConflictError)) {
		t.Fatal("altered original OAuth command accepted", err)
	}
	stale := third
	stale.ExpectedVersion = 0
	stale.CommandID = "BQAAAAAAAAAAAAAAAAAAAA"
	if _, err := restarted.SetPreference(ctx, stale); !errors.As(err, new(i18n.PreferenceConflictError)) {
		t.Fatal("stale CAS accepted", err)
	}
	wrongCSRF := credentials
	wrongCSRF.CSRF, _ = session.NewCSRFToken()
	denied, err := newOAuthPreferenceWriteFixture(pool, c, wrongCSRF)
	if err != nil {
		t.Fatal(err)
	}
	for _, cmd := range []i18n.PreferenceCommand{first, third} {
		if got, err := denied.SetPreference(ctx, cmd); got != (i18n.Preference{}) || !errors.As(err, new(i18n.PreferenceDeniedError)) {
			t.Fatal("OAuth save or replay omitted original CSRF possession", err)
		}
	}
	wrongMethod, err := newOAuthPreferenceWriteFixture(pool, c, password)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := wrongMethod.SetPreference(ctx, third); !errors.As(err, new(i18n.PreferenceDeniedError)) {
		t.Fatal("OAuth writer fell back to password", err)
	}
	unselected, err := NewPreferenceStore(pool, c, credentials)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := unselected.SetPreference(ctx, third); !errors.As(err, new(i18n.PreferenceDeniedError)) {
		t.Fatal("password writer implicitly selected OAuth", err)
	}
	t.Run("original exclusive deadline", func(t *testing.T) {
		changed := c
		now := c.Clock.Now()
		changed.Session.Validation.Clock = &preferenceReadClock{Clock: c.Clock, values: []time.Time{now}}
		changed.Clock = &preferenceReadClock{Clock: c.Clock, values: []time.Time{now, now.Add(20*time.Second - c.Session.Validation.ClockUncertainty)}}
		expired, err := newOAuthPreferenceWriteFixture(pool, changed, credentials)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := expired.SetPreference(ctx, third); !errors.As(err, new(i18n.PreferenceDeniedError)) {
			t.Fatal("OAuth mutation renewed original authority deadline", err)
		}
	})
	for name, control := range map[string]struct{ deny, reset string }{
		"session":             {"UPDATE locale_sessions.sessions SET state='revoked' WHERE session_id='locale-oauth-session'", "UPDATE locale_sessions.sessions SET state='active' WHERE session_id='locale-oauth-session'"},
		"family":              {"UPDATE locale_sessions.families SET version=2", "UPDATE locale_sessions.families SET version=1"},
		"provider credential": {"UPDATE identity.credential_references SET enabled=false WHERE credential_id='oauth-provider'", "UPDATE identity.credential_references SET enabled=true WHERE credential_id='oauth-provider'"},
		"linked account":      {"UPDATE identity.accounts SET linked=false", "UPDATE identity.accounts SET linked=true"},
		"factor generation":   {"UPDATE identity_mfa.factor_authorities SET version=2", "UPDATE identity_mfa.factor_authorities SET version=1"},
		"enrolled factor":     {"UPDATE identity_mfa.factor_authorities SET active_factors=1", "UPDATE identity_mfa.factor_authorities SET active_factors=0"},
		"policy":              {"UPDATE authorization_subject_authorities SET version=2", "UPDATE authorization_subject_authorities SET version=1"},
		"closed preference":   {"UPDATE identity_i18n.preferences SET closed=true", "UPDATE identity_i18n.preferences SET closed=false"},
	} {
		t.Run(name, func(t *testing.T) {
			preferenceExec(t, ctx, pool, control.deny)
			defer preferenceExec(t, ctx, pool, control.reset)
			for _, cmd := range []i18n.PreferenceCommand{first, third} {
				if got, err := restarted.SetPreference(ctx, cmd); got != (i18n.Preference{}) || !errors.As(err, new(i18n.PreferenceDeniedError)) {
					t.Fatal("withdrawn original OAuth authority admitted save or replay", err)
				}
			}
		})
	}
	preferenceExec(t, ctx, pool, "UPDATE identity.credential_references SET enabled=false WHERE credential_id='password'")
	if got, err := restarted.SetPreference(ctx, third); err != nil || got.Locale != "fi" || got.Version != 3 {
		t.Fatal("OAuth mutation depended on password authority", err)
	}
	var after string
	var updates, audits, events int
	if err := pool.Raw().QueryRow(ctx, "SELECT record::text,(SELECT count(*) FROM identity_i18n.preference_updates),(SELECT count(*) FROM preference_test_audits WHERE outcome='committed'),(SELECT count(*) FROM preference_test_outbox) FROM locale_sessions.sessions WHERE session_id='locale-oauth-session'").Scan(&after, &updates, &audits, &events); err != nil || before != after || updates != 3 || audits != 3 || events != 3 {
		t.Fatal("OAuth mutations changed original session or lost atomic effects", err)
	}
}

func TestOAuthPreferenceStoreReconcilesOriginalUnknownCommit(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()
	pool, c, password := preferenceFixture(t, ctx)
	credentials := preferenceOAuthWriteCredentials(t, ctx, pool, c, password)
	store, err := newOAuthPreferenceWriteFixture(pool, c, credentials)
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
	first := i18n.PreferenceCommand{Key: key, Locale: "fi", ConsentNoticeVersion: 7, CommandID: "AgAAAAAAAAAAAAAAAAAAAA"}
	if _, err := store.SetPreference(ctx, first); !errors.As(err, new(i18n.PreferenceOutcomeUnknownError)) {
		t.Fatal("lost OAuth commit acknowledgement was not unknown", err)
	}
	restarted, err := newOAuthPreferenceWriteFixture(pool, c, credentials)
	if err != nil {
		t.Fatal(err)
	}
	second := i18n.PreferenceCommand{Key: key, Locale: "en", ExpectedVersion: 1, ConsentNoticeVersion: 7, CommandID: "AwAAAAAAAAAAAAAAAAAAAA"}
	if got, err := restarted.SetPreference(ctx, second); err != nil || got.Version != 2 {
		t.Fatal("new OAuth command could not follow committed unknown outcome", err)
	}
	want := i18n.Preference{TenantID: key.TenantID, SubjectID: key.SubjectID, Locale: "fi", Version: 1, ConsentNoticeVersion: 7}
	if got, err := restarted.SetPreference(ctx, first); err != nil || got != want {
		t.Fatal("OAuth unknown recovery changed original committed preference", err)
	}
}

func TestOAuthPreferenceStoreRechecksOriginalFactorBeforeCommit(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()
	pool, c, password := preferenceFixture(t, ctx)
	credentials := preferenceOAuthWriteCredentials(t, ctx, pool, c, password)
	store, err := newOAuthPreferenceWriteFixture(pool, c, credentials)
	if err != nil {
		t.Fatal(err)
	}
	store.commit = func(coordinator *kernel.Coordinator, work kernel.Work, result identity.CommandResult) (identity.CommandResult, error) {
		if _, err := work.Exec(ctx, "UPDATE identity_mfa.factor_authorities SET version=2"); err != nil {
			return identity.CommandResult{}, err
		}
		return coordinator.Commit(work, result)
	}
	cmd := i18n.PreferenceCommand{Key: i18n.PreferenceKey{TenantID: "locale-tenant", SubjectID: "locale-user"}, Locale: "fi", ConsentNoticeVersion: 7, CommandID: "AgAAAAAAAAAAAAAAAAAAAA"}
	if got, err := store.SetPreference(ctx, cmd); got != (i18n.Preference{}) || err == nil {
		t.Fatal("late factor withdrawal committed OAuth preference", err)
	}
	var updates, audits, events int
	if err := pool.Raw().QueryRow(ctx, "SELECT (SELECT count(*) FROM identity_i18n.preference_updates),(SELECT count(*) FROM preference_test_audits WHERE outcome='committed'),(SELECT count(*) FROM preference_test_outbox)").Scan(&updates, &audits, &events); err != nil || updates != 0 || audits != 0 || events != 0 {
		t.Fatal("failed final OAuth fence leaked mutation or effects", err)
	}
	var generation int
	if err := pool.Raw().QueryRow(ctx, "SELECT version FROM identity_mfa.factor_authorities").Scan(&generation); err != nil || generation != 1 {
		t.Fatal("failed final fence did not roll back original Work", err)
	}
}
