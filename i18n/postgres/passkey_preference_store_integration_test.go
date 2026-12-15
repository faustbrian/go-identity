//go:build integration

package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/faustbrian/go-identity/i18n"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	database "github.com/faustbrian/go-postgres"
)

// The existing fixture supplies complete stored identified-UV passkey custody
// and real primary RP/mapping/known-empty MFA authorities, not a WebAuthn ceremony.
func TestPasskeyPreferenceStoreSavesAndReplaysOriginalPreference(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()
	pool, c, password := preferenceFixture(t, ctx)
	credentials, selected := preferencePasskeyWriteFixture(t, ctx, pool, c, password)
	store, err := newPasskeyPreferenceWriteFixture(pool, c, selected, credentials)
	if err != nil {
		t.Fatal("construct explicit native passkey preference owner", err)
	}
	sessions, err := sessionpg.NewPasskeySessionService(pool, selected)
	if err != nil {
		t.Fatal(err)
	}
	token, err := session.ParseToken(credentials.Bearer.Token())
	if err != nil {
		t.Fatal(err)
	}
	cookie, err := session.NewCredential(session.CredentialCookie, token)
	if err != nil {
		t.Fatal(err)
	}
	original, err := sessions.Get(ctx, session.GetRequest{TenantID: "locale-tenant", Credential: cookie})
	if err != nil || !original.Authenticated {
		t.Fatal("native identified UV passkey cookie did not authenticate", err)
	}
	key := i18n.PreferenceKey{TenantID: "locale-tenant", SubjectID: "locale-user"}
	first := i18n.PreferenceCommand{Key: key, Locale: "fi", ConsentNoticeVersion: 7, CommandID: "AQAAAAAAAAAAAAAAAAAAAA"}
	want, err := store.SetPreference(ctx, first)
	if err != nil || want.Locale != "fi" || want.Version != 1 || want.ConsentNoticeVersion != 7 {
		t.Fatal("native passkey cookie and original synchronizer did not save locale", err)
	}
	second := i18n.PreferenceCommand{Key: key, Locale: "en", ExpectedVersion: 1, ConsentNoticeVersion: 7, CommandID: "AgAAAAAAAAAAAAAAAAAAAA"}
	if got, err := store.SetPreference(ctx, second); err != nil || got.Locale != "en" || got.Version != 2 {
		t.Fatal("native passkey write did not advance exactly once", err)
	}
	restarted, err := newPasskeyPreferenceWriteFixture(pool, c, selected, credentials)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := restarted.SetPreference(ctx, first); err != nil || got != want {
		t.Fatal("exact passkey retry followed the newer preference projection", err)
	}
	if got, err := restarted.GetPreference(ctx, key); err != nil || got.Locale != "en" || got.Version != 2 {
		t.Fatal("reconstructed passkey writer lost durable current preference", err)
	}
	reader, err := NewPasskeyPreferenceReader(pool, PasskeyPreferenceReaderConfig{Session: selected, Authorization: c.Authorization, Clock: c.Clock, PolicyVersion: c.PolicyVersion, MaximumDuration: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if got, err := reader.Read(ctx, credentials.Bearer, key); err != nil || got.Locale != "en" || got.Version != 2 {
		t.Fatal("existing read-only passkey owner could not read the new native mutation", err)
	}
	third := i18n.PreferenceCommand{Key: key, Locale: "fi", ExpectedVersion: 2, ConsentNoticeVersion: 7, CommandID: "AwAAAAAAAAAAAAAAAAAAAA"}
	t.Run("original observation expires before mutation", func(t *testing.T) {
		now := c.Clock.Now()
		changed := c
		changed.Clock = &preferenceReadClock{Clock: c.Clock, values: []time.Time{now, now.Add(time.Hour)}}
		expired, err := newPasskeyPreferenceWriteFixture(pool, changed, selected, credentials)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := expired.SetPreference(ctx, third); got != (i18n.Preference{}) || !errors.As(err, new(i18n.PreferenceDeniedError)) {
			t.Fatal("passkey preference write renewed expired original authority", err)
		}
	})
	t.Run("missing native passkey authority", func(t *testing.T) {
		invalid := selected
		invalid.Authority = nil
		if got, err := newPasskeyPreferenceWriteFixture(pool, c, invalid, credentials); got != nil || !errors.As(err, new(i18n.PreferenceInputError)) {
			t.Fatal("missing passkey authority constructed a mutation owner", err)
		}
	})
	wrongCSRF := credentials
	wrongCSRF.CSRF, _ = session.NewCSRFToken()
	invalid, err := newPasskeyPreferenceWriteFixture(pool, c, selected, wrongCSRF)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := invalid.SetPreference(ctx, first); got != (i18n.Preference{}) || !errors.As(err, new(i18n.PreferenceDeniedError)) {
		t.Fatal("passkey replay omitted original synchronizer possession", err)
	}
	unselected, err := NewPreferenceStore(pool, c, credentials)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := unselected.SetPreference(ctx, third); got != (i18n.Preference{}) || !errors.As(err, new(i18n.PreferenceDeniedError)) {
		t.Fatal("password default implicitly selected passkey mutation", err)
	}
	wrongMethod, err := newPasskeyPreferenceWriteFixture(pool, c, selected, password)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := wrongMethod.SetPreference(ctx, third); got != (i18n.Preference{}) || !errors.As(err, new(i18n.PreferenceDeniedError)) {
		t.Fatal("passkey owner fell back to a password session", err)
	}
	for name, control := range map[string]struct{ deny, reset string }{
		"revoked session":           {`UPDATE locale_sessions.sessions SET state='revoked' WHERE session_id='locale-passkey-session'`, `UPDATE locale_sessions.sessions SET state='active' WHERE session_id='locale-passkey-session'`},
		"disabled credential":       {`UPDATE identity.credential_references SET enabled=false WHERE credential_id='locale-passkey'`, `UPDATE identity.credential_references SET enabled=true WHERE credential_id='locale-passkey'`},
		"revoked passkey":           {`UPDATE identity_passkey.credentials SET state='revoked'`, `UPDATE identity_passkey.credentials SET state='active'`},
		"changed RP":                {`UPDATE identity_passkey.relying_parties SET rp_id='foreign.example'`, `UPDATE identity_passkey.relying_parties SET rp_id='locale.example'`},
		"changed factor generation": {`UPDATE identity_mfa.factor_authorities SET version=2`, `UPDATE identity_mfa.factor_authorities SET version=1`},
		"enrolled factor":           {`UPDATE identity_mfa.factor_authorities SET active_factors=1`, `UPDATE identity_mfa.factor_authorities SET active_factors=0`},
	} {
		t.Run(name, func(t *testing.T) {
			preferenceExec(t, ctx, pool, control.deny)
			defer preferenceExec(t, ctx, pool, control.reset)
			for _, input := range []i18n.PreferenceCommand{first, third} {
				if got, err := restarted.SetPreference(ctx, input); got != (i18n.Preference{}) || !errors.As(err, new(i18n.PreferenceDeniedError)) {
					t.Fatal("lost original passkey authority admitted a mutation or historical retry", err)
				}
			}
		})
	}
	legacy, err := NewPreferenceStore(pool, c, password)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := legacy.SetPreference(ctx, third); err != nil || got.Locale != "fi" || got.Version != 3 {
		t.Fatal("explicit passkey selection changed the incumbent password writer", err)
	}
	preferenceExec(t, ctx, pool, `UPDATE identity.credential_references SET enabled=false WHERE credential_id='password'`)
	fourth := i18n.PreferenceCommand{Key: key, Locale: "en", ExpectedVersion: 3, ConsentNoticeVersion: 7, CommandID: "BAAAAAAAAAAAAAAAAAAAAA"}
	if got, err := restarted.SetPreference(ctx, fourth); err != nil || got.Locale != "en" || got.Version != 4 {
		t.Fatal("native passkey preference depended on a password credential", err)
	}
	after, err := sessions.Get(ctx, session.GetRequest{TenantID: key.TenantID, Credential: cookie})
	if err != nil || !after.Authenticated || !reflect.DeepEqual(original.Session, after.Session) {
		t.Fatal("locale mutations changed original passkey authentication, authority, CSRF or lifetime", err)
	}
	var updates, audits, events int
	if err := pool.Raw().QueryRow(ctx, `SELECT (SELECT count(*) FROM identity_i18n.preference_updates), (SELECT count(*) FROM preference_test_audits WHERE outcome='committed'), (SELECT count(*) FROM preference_test_outbox)`).Scan(&updates, &audits, &events); err != nil || updates != 4 || audits != 4 || events != 4 {
		t.Fatal("passkey preference/replay lost existing mutation/audit/lifecycle atomicity", err)
	}
}

func newPasskeyPreferenceWriteFixture(pool *database.Pool, c PreferenceStoreConfig, selected sessionpg.PasskeySessionServiceConfig, credentials PreferenceCredentials) (*PreferenceStore, error) {
	return NewPasskeyPreferenceStore(pool, PasskeyPreferenceStoreConfig{
		Supported: c.Supported, CurrentNoticeVersion: c.CurrentNoticeVersion,
		PolicyID: c.PolicyID, PolicyVersion: c.PolicyVersion, AuditRetentionVersion: c.AuditRetentionVersion,
		Authorization: c.Authorization, Clock: c.Clock, CSRFKey: c.CSRFKey,
		Coordinator: c.Coordinator, Audit: c.Audit, Lifecycle: c.Lifecycle, Session: selected,
	}, credentials)
}

func preferencePasskeyWriteFixture(t *testing.T, ctx context.Context, pool *database.Pool, c PreferenceStoreConfig, password PreferenceCredentials) (PreferenceCredentials, sessionpg.PasskeySessionServiceConfig) {
	t.Helper()
	bearer, reader := preferencePasskeyFixture(t, ctx, pool, c, password)
	csrf, err := session.NewCSRFToken()
	if err != nil {
		t.Fatal(err)
	}
	state, err := csrf.Digest(c.CSRFKey, session.CSRFBinding{TenantID: "locale-tenant", SessionID: "locale-passkey-session", SessionVersion: 1})
	if err != nil {
		t.Fatal(err)
	}
	bindings, _ := state.Bindings()
	payload, err := json.Marshal(bindings)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Raw().Exec(ctx, `UPDATE locale_sessions.sessions SET record=jsonb_set(jsonb_set(record,'{Schema}','2'),'{CSRF}',$1::jsonb) WHERE session_id='locale-passkey-session'`, string(payload)); err != nil {
		t.Fatal(err)
	}
	return PreferenceCredentials{Bearer: bearer, CSRF: csrf}, reader.Session
}
