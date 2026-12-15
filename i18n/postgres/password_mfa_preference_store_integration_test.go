//go:build integration

package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/i18n"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	database "github.com/faustbrian/go-postgres"
)

// Stored provenance uses public session constructors and the session owner's
// documented closed projection. Native current-authority reads and the exact
// preference Work execute here; password comparison/TOTP completion are upstream.
func TestPasswordMFAPreferenceStoreSavesAndRecoversOriginalPreference(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()
	pool, c, credentials, original := preferencePasswordMFAWriteFixture(t, ctx)
	selected := preferencePasswordMFAStoreConfig(c)
	for name, invalidate := range map[string]func(*PasswordMFAPreferenceStoreConfig){
		"nonpassword method":       func(c *PasswordMFAPreferenceStoreConfig) { c.Session.Profile.AuthenticationMethod = "oauth" },
		"foreign credential owner": func(c *PasswordMFAPreferenceStoreConfig) { c.Session.Profile.CredentialOwner = "other" },
		"missing policy":           func(c *PasswordMFAPreferenceStoreConfig) { c.Authorization = nil },
		"missing notice":           func(c *PasswordMFAPreferenceStoreConfig) { c.CurrentNoticeVersion = 0 },
	} {
		t.Run(name, func(t *testing.T) {
			invalid := selected
			invalidate(&invalid)
			if got, err := NewPasswordMFAPreferenceStoreFactory(pool, invalid); got != nil || !errors.As(err, new(i18n.PreferenceInputError)) {
				t.Fatal("invalid password/TOTP composition was accepted", err)
			}
		})
	}
	factory, err := NewPasswordMFAPreferenceStoreFactory(pool, selected)
	if err != nil {
		t.Fatal("construct native password/TOTP preference factory", err)
	}
	store, err := factory.ForSession(credentials)
	if err != nil {
		t.Fatal(err)
	}
	key := i18n.PreferenceKey{TenantID: "locale-tenant", SubjectID: "locale-user"}
	if got, err := store.GetPreference(ctx, key); got != (i18n.Preference{}) || !errors.As(err, new(i18n.PreferenceNotFoundError)) {
		t.Fatal("absence became a saved locale", err)
	}
	first := i18n.PreferenceCommand{Key: key, Locale: "fi", ConsentNoticeVersion: 7, CommandID: "AQAAAAAAAAAAAAAAAAAAAA"}
	want, err := store.SetPreference(ctx, first)
	if err != nil || want.Locale != "fi" || want.Version != 1 || want.ConsentNoticeVersion != 7 {
		t.Fatal("original completed password/TOTP cookie and synchronizer could not save locale", err)
	}
	second := i18n.PreferenceCommand{Key: key, Locale: "en", ExpectedVersion: 1, ConsentNoticeVersion: 7, CommandID: "AgAAAAAAAAAAAAAAAAAAAA"}
	store.commit = func(coordinator *kernel.Coordinator, work kernel.Work, result identity.CommandResult) (identity.CommandResult, error) {
		committed, err := coordinator.Commit(work, result)
		if err != nil || committed.Outcome != identity.CommitOutcomeCommitted {
			return committed, err
		}
		return identity.CommandResult{Binding: committed.Binding, Outcome: identity.CommitOutcomeUnknown, Feature: committed.Feature}, identity.UnknownCommitError{CommandID: committed.Binding.CommandID}
	}
	if got, err := store.SetPreference(ctx, second); got != (i18n.Preference{}) || !errors.As(err, new(i18n.PreferenceOutcomeUnknownError)) {
		t.Fatal("lost native commit acknowledgement did not stay unknown", err)
	}
	restarted, err := NewPasswordMFAPreferenceStore(pool, selected, credentials)
	if err != nil {
		t.Fatal(err)
	}
	third := i18n.PreferenceCommand{Key: key, Locale: "fi", ExpectedVersion: 2, ConsentNoticeVersion: 7, CommandID: "AwAAAAAAAAAAAAAAAAAAAA"}
	if got, err := restarted.SetPreference(ctx, third); err != nil || got.Version != 3 {
		t.Fatal("committed unknown command blocked a new version", err)
	}
	if got, err := restarted.SetPreference(ctx, second); err != nil || got.Version != 2 || got.Locale != "en" {
		t.Fatal("unknown-outcome recovery followed a newer preference", err)
	}
	if got, err := restarted.SetPreference(ctx, first); err != nil || got != want {
		t.Fatal("exact retry changed its historical preference", err)
	}
	if got, err := restarted.GetPreference(ctx, key); err != nil || got.Version != 3 || got.Locale != "fi" {
		t.Fatal("reconstructed request did not read durable current locale", err)
	}
	for name, change := range map[string]struct{ deny, reset string }{
		"closed lifecycle":       {`UPDATE identity_i18n.preferences SET closed=true`, `UPDATE identity_i18n.preferences SET closed=false`},
		"changed current factor": {`UPDATE identity_mfa.factor_authorities SET version=3`, `UPDATE identity_mfa.factor_authorities SET version=2`},
	} {
		t.Run("committed retry denies "+name, func(t *testing.T) {
			preferenceExec(t, ctx, pool, change.deny)
			defer preferenceExec(t, ctx, pool, change.reset)
			if got, err := restarted.SetPreference(ctx, first); got != (i18n.Preference{}) || !errors.As(err, new(i18n.PreferenceDeniedError)) {
				t.Fatal("historical retry bypassed current authority or lifecycle", err)
			}
		})
	}
	for name, change := range map[string]func(*i18n.PreferenceCommand){
		"changed historical locale":  func(cmd *i18n.PreferenceCommand) { cmd.Locale = "en" },
		"changed historical version": func(cmd *i18n.PreferenceCommand) { cmd.ExpectedVersion = 1 },
	} {
		t.Run(name, func(t *testing.T) {
			altered := first
			change(&altered)
			if got, err := restarted.SetPreference(ctx, altered); got != (i18n.Preference{}) || !errors.As(err, new(i18n.PreferenceConflictError)) {
				t.Fatal("same-command changed intent was not rejected", err)
			}
		})
	}
	stale := third
	stale.CommandID, stale.ExpectedVersion = "BAAAAAAAAAAAAAAAAAAAAA", 0
	if got, err := restarted.SetPreference(ctx, stale); got != (i18n.Preference{}) || !errors.As(err, new(i18n.PreferenceConflictError)) {
		t.Fatal("stale preference CAS advanced", err)
	}
	assertPreferencePasswordMFAUnchanged(t, ctx, pool, c, credentials, original, 3)
}

func TestPasswordMFAPreferenceStoreRejectsChangedCurrentAuthority(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()
	pool, c, credentials, _ := preferencePasswordMFAWriteFixture(t, ctx)
	command := i18n.PreferenceCommand{Key: i18n.PreferenceKey{TenantID: "locale-tenant", SubjectID: "locale-user"}, Locale: "fi", ConsentNoticeVersion: 7, CommandID: "AQAAAAAAAAAAAAAAAAAAAA"}
	for name, change := range map[string]struct{ deny, reset string }{
		"session":             {`UPDATE locale_sessions.sessions SET state='revoked'`, `UPDATE locale_sessions.sessions SET state='active'`},
		"family":              {`UPDATE locale_sessions.families SET version=2`, `UPDATE locale_sessions.families SET version=1`},
		"password":            {`UPDATE identity.credential_references SET enabled=false`, `UPDATE identity.credential_references SET enabled=true`},
		"user":                {`UPDATE identity.users SET status='deleted'`, `UPDATE identity.users SET status='active'`},
		"authorization":       {`UPDATE authorization_subject_authorities SET version=2`, `UPDATE authorization_subject_authorities SET version=1`},
		"factor generation":   {`UPDATE identity_mfa.factor_authorities SET version=3`, `UPDATE identity_mfa.factor_authorities SET version=2`},
		"original enrollment": {`UPDATE identity_mfa.totp_factors SET enrollment_version=2`, `UPDATE identity_mfa.totp_factors SET enrollment_version=1`},
		"revoked factor":      {`UPDATE identity_mfa.totp_factors SET state=3,encrypted_secret=NULL,last_step=NULL`, `UPDATE identity_mfa.totp_factors SET state=2,encrypted_secret=decode('01','hex'),last_step=123`},
	} {
		t.Run(name, func(t *testing.T) {
			preferenceExec(t, ctx, pool, change.deny)
			defer preferenceExec(t, ctx, pool, change.reset)
			store, err := NewPasswordMFAPreferenceStore(pool, preferencePasswordMFAStoreConfig(c), credentials)
			if err != nil {
				t.Fatal(err)
			}
			if got, err := store.SetPreference(ctx, command); got != (i18n.Preference{}) || !errors.As(err, new(i18n.PreferenceDeniedError)) {
				t.Fatal("changed native authority still saved locale", err)
			}
		})
	}
	for name, change := range map[string]func(*PreferenceStoreConfig, *PreferenceCredentials, *i18n.PreferenceCommand){
		"missing synchronizer": func(_ *PreferenceStoreConfig, c *PreferenceCredentials, _ *i18n.PreferenceCommand) {
			c.CSRF = session.CSRFToken{}
		},
		"foreign synchronizer": func(_ *PreferenceStoreConfig, c *PreferenceCredentials, _ *i18n.PreferenceCommand) {
			c.CSRF, _ = session.NewCSRFToken()
		},
		"foreign tenant": func(_ *PreferenceStoreConfig, _ *PreferenceCredentials, c *i18n.PreferenceCommand) {
			c.Key.TenantID = "other"
		},
		"foreign subject": func(_ *PreferenceStoreConfig, _ *PreferenceCredentials, c *i18n.PreferenceCommand) {
			c.Key.SubjectID = "other"
		},
		"wrong notice": func(_ *PreferenceStoreConfig, _ *PreferenceCredentials, c *i18n.PreferenceCommand) {
			c.ConsentNoticeVersion = 6
		},
		"unsupported locale": func(_ *PreferenceStoreConfig, _ *PreferenceCredentials, c *i18n.PreferenceCommand) { c.Locale = "sv" },
		"expired observation": func(c *PreferenceStoreConfig, _ *PreferenceCredentials, _ *i18n.PreferenceCommand) {
			now := c.Clock.Now()
			c.Session.Validation.Clock = &preferenceReadClock{Clock: c.Clock, values: []time.Time{now}}
			deadline := now.Add(20*time.Second - c.Session.Validation.ClockUncertainty)
			c.Clock = &preferenceReadClock{Clock: c.Clock, values: []time.Time{now, deadline}}
		},
	} {
		t.Run(name, func(t *testing.T) {
			selected, custody, input := c, credentials, command
			change(&selected, &custody, &input)
			store, err := NewPasswordMFAPreferenceStore(pool, preferencePasswordMFAStoreConfig(selected), custody)
			if err != nil {
				t.Fatal(err)
			}
			if got, err := store.SetPreference(ctx, input); got != (i18n.Preference{}) || err == nil {
				t.Fatal("invalid scope or original custody saved locale", err)
			}
		})
	}
	var updates int
	if err := pool.Raw().QueryRow(ctx, `SELECT count(*) FROM identity_i18n.preference_updates`).Scan(&updates); err != nil || updates != 0 {
		t.Fatal("rejected request left preference history", err)
	}
}

func TestPasswordMFAPreferenceStoreRechecksOriginalFactorsAtCommit(t *testing.T) {
	for _, mutation := range []string{
		`UPDATE identity_mfa.factor_authorities SET version=3`,
		`UPDATE identity_mfa.totp_factors SET enrollment_version=2`,
		`UPDATE identity.credential_references SET version=2`,
		`UPDATE locale_sessions.sessions SET state='revoked'`,
	} {
		t.Run(mutation, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
			defer cancel()
			pool, c, credentials, _ := preferencePasswordMFAWriteFixture(t, ctx)
			store, err := NewPasswordMFAPreferenceStore(pool, preferencePasswordMFAStoreConfig(c), credentials)
			if err != nil {
				t.Fatal(err)
			}
			store.commit = func(coordinator *kernel.Coordinator, work kernel.Work, result identity.CommandResult) (identity.CommandResult, error) {
				if _, err := work.Exec(ctx, mutation); err != nil {
					return identity.CommandResult{}, err
				}
				return coordinator.Commit(work, result)
			}
			command := i18n.PreferenceCommand{Key: i18n.PreferenceKey{TenantID: "locale-tenant", SubjectID: "locale-user"}, Locale: "fi", ConsentNoticeVersion: 7, CommandID: "AQAAAAAAAAAAAAAAAAAAAA"}
			if got, err := store.SetPreference(ctx, command); got != (i18n.Preference{}) || !errors.As(err, new(i18n.PreferenceDeniedError)) {
				t.Fatal("changed original authority passed final-to-commit fence", err)
			}
			var preferences, updates, outbox int
			if err := pool.Raw().QueryRow(ctx, `SELECT (SELECT count(*) FROM identity_i18n.preferences),(SELECT count(*) FROM identity_i18n.preference_updates),(SELECT count(*) FROM preference_test_outbox)`).Scan(&preferences, &updates, &outbox); err != nil || preferences != 0 || updates != 0 || outbox != 0 {
				t.Fatal("failed final native check retained mutation effects", err)
			}
		})
	}
}

func TestPasswordMFAPreferenceStoreRejectsUnselectedSessionMethods(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()
	pool, c, credentials, original := preferencePasswordMFAWriteFixture(t, ctx)
	key := i18n.PreferenceKey{TenantID: "locale-tenant", SubjectID: "locale-user"}
	command := i18n.PreferenceCommand{Key: key, Locale: "fi", ConsentNoticeVersion: 7, CommandID: "AQAAAAAAAAAAAAAAAAAAAA"}
	var originalPayload string
	if err := pool.Raw().QueryRow(ctx, `SELECT record::text FROM locale_sessions.sessions`).Scan(&originalPayload); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(map[string]any){
		"password alone": func(record map[string]any) {
			record["Schema"] = 2
			delete(record, "MFA")
			record["Authentication"].(map[string]any)["Proof"].(map[string]any)["Purpose"] = "session-issue"
			record["Authority"].(map[string]any)["Factor"] = session.OptionalAuthorityBinding{}
		},
		"recovery code": func(record map[string]any) {
			record["Schema"] = 16
			factor := record["MFA"].(map[string]any)
			factor["Method"], factor["RecoverySetID"], factor["RecoverySetVersion"] = "recovery-code", "BwcHBwcHBwcHBwcHBwcHBw", 1
		},
	} {
		t.Run(name, func(t *testing.T) {
			var record map[string]any
			if err := json.Unmarshal([]byte(originalPayload), &record); err != nil {
				t.Fatal(err)
			}
			change(record)
			payload, err := json.Marshal(record)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := pool.Raw().Exec(ctx, `UPDATE locale_sessions.sessions SET record=$1::jsonb`, payload); err != nil {
				t.Fatal("install complete unsupported record", err)
			}
			defer func() {
				if _, err := pool.Raw().Exec(ctx, `UPDATE locale_sessions.sessions SET record=$1::jsonb`, originalPayload); err != nil {
					t.Error(err)
				}
			}()
			if name == "recovery code" {
				native, err := sessionpg.NewMFAPasswordSessionService(pool, c.Session)
				if err != nil {
					t.Fatal(err)
				}
				token, _ := session.ParseToken(credentials.Bearer.Token())
				cookie, _ := session.NewCredential(session.CredentialCookie, token)
				observed, err := native.Get(ctx, session.GetRequest{TenantID: key.TenantID, Credential: cookie})
				if err != nil || !observed.Authenticated {
					t.Fatal("complete recovery-code fixture did not reach native MFA admission", err)
				}
			}
			store, err := NewPasswordMFAPreferenceStore(pool, preferencePasswordMFAStoreConfig(c), credentials)
			if err != nil {
				t.Fatal(err)
			}
			if got, err := store.SetPreference(ctx, command); got != (i18n.Preference{}) || !errors.As(err, new(i18n.PreferenceDeniedError)) {
				t.Fatal("unselected session method saved preference", err)
			}
			if got, err := store.GetPreference(ctx, key); got != (i18n.Preference{}) || !errors.As(err, new(i18n.PreferenceDeniedError)) {
				t.Fatal("unselected session method read preference", err)
			}
		})
	}
	password, err := NewPreferenceStore(pool, c, credentials)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := password.SetPreference(ctx, command); got != (i18n.Preference{}) || !errors.As(err, new(i18n.PreferenceDeniedError)) {
		t.Fatal("incumbent password-only Store accepted completed MFA", err)
	}
	assertPreferencePasswordMFAUnchanged(t, ctx, pool, c, credentials, original, 0)
}

func preferencePasswordMFAStoreConfig(c PreferenceStoreConfig) PasswordMFAPreferenceStoreConfig {
	return PasswordMFAPreferenceStoreConfig{
		Supported: c.Supported, CurrentNoticeVersion: c.CurrentNoticeVersion,
		PolicyID: c.PolicyID, PolicyVersion: c.PolicyVersion, AuditRetentionVersion: c.AuditRetentionVersion,
		Authorization: c.Authorization, Clock: c.Clock, Session: c.Session, CSRFKey: c.CSRFKey,
		Coordinator: c.Coordinator, Audit: c.Audit, Lifecycle: c.Lifecycle,
	}
}

func preferencePasswordMFAWriteFixture(t *testing.T, ctx context.Context) (*database.Pool, PreferenceStoreConfig, PreferenceCredentials, session.GetResult) {
	t.Helper()
	pool, c, credentials := preferenceFixture(t, ctx)
	reader, err := sessionpg.NewSessionService(pool, c.Session)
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
	observed, err := reader.Get(ctx, session.GetRequest{TenantID: "locale-tenant", Credential: cookie})
	if err != nil || !observed.Authenticated {
		t.Fatal("original password fixture unavailable", err)
	}
	for _, source := range []migrations.Source{
		sessionpg.OTPMigrationSource{Schema: "locale_sessions", Version: 32},
		sessionpg.CredentialContinuationMigrationSource{Schema: "locale_sessions", Version: 33},
		sessionpg.MagicLinkMigrationSource{Schema: "locale_sessions", Version: 34},
		sessionpg.MFAMigrationSource{Schema: "locale_sessions", Version: 35},
		sessionpg.PasswordMFAMigrationSource{Schema: "locale_sessions", Version: 36},
		sessionpg.MFARecoveryMigrationSource{Schema: "locale_sessions", Version: 37},
		mfapg.TOTPFactorMigrationSource{Base: mfapg.MigrationSource{Version: 38}, Version: 39},
	} {
		history, err := source.Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, step := range history {
			preferenceExec(t, ctx, pool, step.UpSQL())
		}
	}
	preferenceExec(t, ctx, pool, `INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields) VALUES(decode(repeat('01',16),'hex'),'locale-tenant','identity.password.signup',decode(repeat('01',32),'hex'),1,decode('01','hex')),(decode(repeat('02',16),'hex'),'locale-tenant','identity.mfa.enable',decode(repeat('02',32),'hex'),1,decode('02','hex'));
INSERT INTO identity.commands(command_id,tenant_id,purpose) VALUES(decode(repeat('01',16),'hex'),'locale-tenant','identity.password.signup'),(decode(repeat('02',16),'hex'),'locale-tenant','identity.mfa.enable');
INSERT INTO identity_mfa.factor_authorities(tenant_id,user_id,version,active_factors,initialized_command_id,initialized_purpose) VALUES('locale-tenant','locale-user',2,1,decode(repeat('01',16),'hex'),'identity.password.signup');
INSERT INTO identity_mfa.totp_factors(tenant_id,user_id,factor_id,state,enrollment_version,row_version,algorithm,digits,period_seconds,skew_steps,issuer,encrypted_secret,last_step,reveal_consumed,created_command_id,created_purpose,created_at,enrollment_expires_at,confirmed_at) VALUES('locale-tenant','locale-user','BgYGBgYGBgYGBgYGBgYGBg',2,1,7,'SHA1',6,30,0,'Example',decode('01','hex'),123,true,decode(repeat('02',16),'hex'),'identity.mfa.enable',clock_timestamp()-interval '2 minutes',clock_timestamp()+interval '3 minutes',clock_timestamp()-interval '1 minute')`)
	spec, err := observed.Session.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	now := c.Clock.Now().UTC().Truncate(time.Microsecond)
	spec.Authentication.Proof.ID, spec.Authentication.Proof.Purpose = "AAAAAAAAAAAAAAAAAAAAAQ", session.PasswordMFAPrimaryPurpose
	spec.Authentication.Proof.IssuedAt, spec.Authentication.Proof.ExpiresAt = now.Add(-time.Minute), now.Add(4*time.Minute)
	spec.Authentication.Proof.Assurance = auth.AssuranceSingleFactor
	vector, err := spec.Authority.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	factorKey, err := mfapg.FactorAuthorityKey(spec.TenantID, spec.UserID)
	if err != nil {
		t.Fatal(err)
	}
	vector.Factor = session.OptionalAuthorityBinding{Present: true, Binding: session.AuthorityBinding{ScopeKey: factorKey, Version: 2}}
	spec.Authority, err = session.NewAuthoritySnapshot(vector)
	if err != nil {
		t.Fatal(err)
	}
	remember, err := spec.Remember.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	factor, err := session.NewMFAAuthentication(session.MFAAuthenticationSpec{
		CommandID: "AwMDAwMDAwMDAwMDAwMDAw", PrimaryCommandID: "AAAAAAAAAAAAAAAAAAAAAQ", ContinuationID: "BQUFBQUFBQUFBQUFBQUFBQ",
		ContinuationScopeDigest: [32]byte{1}, Method: "totp", FactorID: "BgYGBgYGBgYGBgYGBgYGBg", EnrollmentVersion: 1,
		FactorAuthorityVersion: 2, ContinuationVersion: 1, Remember: remember, VerifiedAt: spec.IssuedAt, ValidUntil: now.Add(4 * time.Minute),
	})
	if err != nil {
		t.Fatal(err)
	}
	completed, err := session.NewSessionWithPasswordMFAAndCSRF(spec, factor, observed.Session.CSRFState())
	if err != nil {
		t.Fatal(err)
	}
	var payload map[string]any
	var wire string
	if err := pool.Raw().QueryRow(ctx, `SELECT record::text FROM locale_sessions.sessions`).Scan(&wire); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(wire), &payload); err != nil {
		t.Fatal(err)
	}
	mfa, err := factor.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	payload["Schema"], payload["Authentication"], payload["Authority"], payload["MFA"] = 12, spec.Authentication, vector, mfa
	written, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Raw().Exec(ctx, `UPDATE locale_sessions.sessions SET record=$1::jsonb`, written); err != nil {
		t.Fatal("install closed completed password/TOTP projection", err)
	}
	selected, err := sessionpg.NewMFAPasswordSessionService(pool, c.Session)
	if err != nil {
		t.Fatal(err)
	}
	original, err := selected.Get(ctx, session.GetRequest{TenantID: "locale-tenant", Credential: cookie})
	if err != nil || !original.Authenticated || !reflect.DeepEqual(original.Session, completed) {
		t.Fatal("exact public native password/TOTP session did not authenticate", err)
	}
	return pool, c, credentials, original
}

func assertPreferencePasswordMFAUnchanged(t *testing.T, ctx context.Context, pool *database.Pool, c PreferenceStoreConfig, credentials PreferenceCredentials, original session.GetResult, writes int) {
	t.Helper()
	reader, err := sessionpg.NewMFAPasswordSessionService(pool, c.Session)
	if err != nil {
		t.Fatal(err)
	}
	token, _ := session.ParseToken(credentials.Bearer.Token())
	cookie, _ := session.NewCredential(session.CredentialCookie, token)
	after, err := reader.Get(ctx, session.GetRequest{TenantID: "locale-tenant", Credential: cookie})
	if err != nil || !after.Authenticated || !reflect.DeepEqual(after.Session, original.Session) {
		t.Fatal("locale update renewed or changed original session/MFA custody", err)
	}
	var generation, enrollment, rowVersion, lastStep, updates, audits, outbox int
	var revealConsumed bool
	if err := pool.Raw().QueryRow(ctx, `SELECT a.version,f.enrollment_version,f.row_version,f.last_step,f.reveal_consumed,(SELECT count(*) FROM identity_i18n.preference_updates),(SELECT count(*) FROM preference_test_audits WHERE outcome='committed'),(SELECT count(*) FROM preference_test_outbox) FROM identity_mfa.factor_authorities a JOIN identity_mfa.totp_factors f USING(tenant_id,user_id)`).Scan(&generation, &enrollment, &rowVersion, &lastStep, &revealConsumed, &updates, &audits, &outbox); err != nil || generation != 2 || enrollment != 1 || rowVersion != 7 || lastStep != 123 || !revealConsumed || updates != writes || audits != writes || outbox != writes {
		t.Fatal("locale operation consumed MFA or duplicated durable effects", err)
	}
}
