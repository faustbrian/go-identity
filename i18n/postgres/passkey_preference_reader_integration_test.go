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
	authenticationv3 "github.com/faustbrian/go-authentication/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/i18n"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	passkeypg "github.com/faustbrian/go-passkey/postgres"
	database "github.com/faustbrian/go-postgres"
)

// Owner rows and a stored session are fixtures: the real native session,
// passkey/RP and known-empty MFA readers perform admission. This does not prove
// a WebAuthn ceremony, credential possession or passkey session issuance.
func TestPasskeyPreferenceReaderUsesNativeScopedReadOnlyAuthority(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	pool, c, credentials := preferenceFixture(t, ctx)
	writer, err := NewPreferenceStore(pool, c, credentials)
	if err != nil {
		t.Fatal(err)
	}
	key := i18n.PreferenceKey{TenantID: "locale-tenant", SubjectID: "locale-user"}
	passkey, config := preferencePasskeyFixture(t, ctx, pool, c, credentials)
	reader, err := NewPasskeyPreferenceReader(pool, config)
	if err != nil {
		t.Fatal("construct native passkey read-only owner", err)
	}
	if got, err := reader.Read(ctx, passkey, key); got != (i18n.Preference{}) || !errors.As(err, new(i18n.PreferenceNotFoundError)) {
		t.Fatal("absent durable preference became a fallback", err)
	}
	t.Run("original deadline after absence", func(t *testing.T) {
		changed := config
		now := time.Now()
		changed.Clock = &preferenceReadClock{Clock: c.Clock, values: []time.Time{now, now, now.Add(time.Hour)}}
		current, err := NewPasskeyPreferenceReader(pool, changed)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := current.Read(ctx, passkey, key); got != (i18n.Preference{}) || !errors.As(err, new(i18n.PreferenceDeniedError)) {
			t.Fatal("absence selected fallback after original authority expired", err)
		}
	})
	want, err := writer.SetPreference(ctx, i18n.PreferenceCommand{Key: key, Locale: "fi", ConsentNoticeVersion: 7, CommandID: "AQAAAAAAAAAAAAAAAAAAAA"})
	if err != nil {
		t.Fatal("persist original authenticated preference", err)
	}
	if got, err := reader.Read(ctx, passkey, key); err != nil || got != want {
		t.Fatal("passkey reader did not return exact durable preference", err)
	}
	restarted, err := NewPasskeyPreferenceReader(pool, config)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := restarted.Read(ctx, passkey, key); err != nil || got != want {
		t.Fatal("new reader did not read persisted preference", err)
	}
	if got, err := reader.Read(ctx, credentials.Bearer, key); got != (i18n.Preference{}) || !errors.As(err, new(i18n.PreferenceDeniedError)) {
		t.Fatal("passkey-only reader fell back to password", err)
	}
	passwordReader, err := NewPasswordMFAPreferenceReader(pool, PasswordMFAPreferenceReaderConfig{Session: c.Session, Authorization: c.Authorization, Clock: c.Clock, PolicyVersion: c.PolicyVersion, MaximumDuration: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if got, err := passwordReader.Read(ctx, passkey, key); got != (i18n.Preference{}) || !errors.As(err, new(i18n.PreferenceDeniedError)) {
		t.Fatal("default password/MFA reader accepted a passkey session", err)
	}
	for name, invalidate := range map[string]func(*PasskeyPreferenceReaderConfig){
		"missing policy":              func(c *PasskeyPreferenceReaderConfig) { c.Authorization = nil },
		"missing clock":               func(c *PasskeyPreferenceReaderConfig) { c.Clock = nil },
		"missing revision":            func(c *PasskeyPreferenceReaderConfig) { c.PolicyVersion = 0 },
		"unbounded duration":          func(c *PasskeyPreferenceReaderConfig) { c.MaximumDuration = 0 },
		"excessive duration":          func(c *PasskeyPreferenceReaderConfig) { c.MaximumDuration = 6 * time.Second },
		"missing passkey authority":   func(c *PasskeyPreferenceReaderConfig) { c.Session.Authority = nil },
		"typed nil passkey authority": func(c *PasskeyPreferenceReaderConfig) { c.Session.Authority = (*passkeypg.SessionAuthority)(nil) },
		"missing RP namespace":        func(c *PasskeyPreferenceReaderConfig) { c.Session.Profile.RPNamespace = "" },
	} {
		t.Run(name, func(t *testing.T) {
			invalid := config
			invalidate(&invalid)
			if got, err := NewPasskeyPreferenceReader(pool, invalid); got != nil || !errors.As(err, new(i18n.PreferenceInputError)) {
				t.Fatal("invalid passkey reader composition accepted", err)
			}
		})
	}
	for name, target := range map[string]i18n.PreferenceKey{
		"foreign tenant":  {TenantID: "foreign", SubjectID: key.SubjectID},
		"foreign subject": {TenantID: key.TenantID, SubjectID: "foreign"},
	} {
		t.Run(name, func(t *testing.T) {
			if got, err := reader.Read(ctx, passkey, target); got != (i18n.Preference{}) || !errors.As(err, new(i18n.PreferenceDeniedError)) {
				t.Fatal("reader disclosed a cross-scope preference", err)
			}
		})
	}
	for name, change := range map[string]struct{ deny, reset string }{
		"session":                    {`UPDATE locale_sessions.sessions SET state='revoked' WHERE session_id='locale-passkey-session'`, `UPDATE locale_sessions.sessions SET state='active' WHERE session_id='locale-passkey-session'`},
		"credential":                 {`UPDATE identity.credential_references SET enabled=false WHERE credential_id='locale-passkey'`, `UPDATE identity.credential_references SET enabled=true WHERE credential_id='locale-passkey'`},
		"authorization authority":    {`UPDATE authorization_subject_authorities SET version=2`, `UPDATE authorization_subject_authorities SET version=1`},
		"user":                       {`UPDATE identity.users SET status='deleted'`, `UPDATE identity.users SET status='active'`},
		"closed preference":          {`UPDATE identity_i18n.preferences SET closed=true`, `UPDATE identity_i18n.preferences SET closed=false`},
		"passkey mapping generation": {`UPDATE identity_passkey.user_handles SET authority_version=2`, `UPDATE identity_passkey.user_handles SET authority_version=1`},
		"passkey credential revoked": {`UPDATE identity_passkey.credentials SET state='revoked'`, `UPDATE identity_passkey.credentials SET state='active'`},
		"passkey credential version": {`UPDATE identity_passkey.credentials SET version=2`, `UPDATE identity_passkey.credentials SET version=1`},
		"RP binding":                 {`UPDATE identity_passkey.relying_parties SET rp_id='foreign.example'`, `UPDATE identity_passkey.relying_parties SET rp_id='locale.example'`},
		"MFA generation":             {`UPDATE identity_mfa.factor_authorities SET version=2`, `UPDATE identity_mfa.factor_authorities SET version=1`},
		"enrolled factor":            {`UPDATE identity_mfa.factor_authorities SET active_factors=1`, `UPDATE identity_mfa.factor_authorities SET active_factors=0`},
	} {
		t.Run(name, func(t *testing.T) {
			preferenceExec(t, ctx, pool, change.deny)
			defer preferenceExec(t, ctx, pool, change.reset)
			if got, err := reader.Read(ctx, passkey, key); got != (i18n.Preference{}) || !errors.As(err, new(i18n.PreferenceDeniedError)) {
				t.Fatal("withdrawn native authority disclosed stored preference", err)
			}
		})
	}
	t.Run("original deadline after lookup", func(t *testing.T) {
		changed := config
		now := time.Now()
		changed.Clock = &preferenceReadClock{Clock: c.Clock, values: []time.Time{now, now, now.Add(time.Hour)}}
		current, err := NewPasskeyPreferenceReader(pool, changed)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := current.Read(ctx, passkey, key); got != (i18n.Preference{}) || !errors.As(err, new(i18n.PreferenceDeniedError)) {
			t.Fatal("expired original authority disclosed preference", err)
		}
	})
	t.Run("caller cancellation", func(t *testing.T) {
		canceled, stop := context.WithCancel(ctx)
		stop()
		if got, err := reader.Read(canceled, passkey, key); got != (i18n.Preference{}) || !errors.Is(err, context.Canceled) {
			t.Fatal("canceled read disclosed preference", err)
		}
	})
	t.Run("revision mismatch", func(t *testing.T) {
		changed := config
		changed.PolicyVersion++
		current, err := NewPasskeyPreferenceReader(pool, changed)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := current.Read(ctx, passkey, key); got != (i18n.Preference{}) || !errors.As(err, new(i18n.PreferenceUnavailableError)) {
			t.Fatal("unmatched current policy revision disclosed preference", err)
		}
	})
	t.Run("nil context", func(t *testing.T) {
		if got, err := reader.Read(nil, passkey, key); got != (i18n.Preference{}) || !errors.As(err, new(i18n.PreferenceInputError)) {
			t.Fatal("nil context reached native read", err)
		}
	})
	for _, subject := range []string{"", "with space", strings.Repeat("x", 129), string([]byte{0xff})} {
		if got, err := reader.Read(ctx, passkey, i18n.PreferenceKey{TenantID: key.TenantID, SubjectID: identity.UserID(subject)}); got != (i18n.Preference{}) || !errors.As(err, new(i18n.PreferenceInputError)) {
			t.Fatal("invalid personal-data scope reached native lookup", err)
		}
	}
	if got, err := reader.Read(ctx, authentication.NewBearerCredential("invalid"), key); got != (i18n.Preference{}) || !errors.As(err, new(i18n.PreferenceDeniedError)) {
		t.Fatal("malformed bearer was not denied", err)
	}
	t.Run("unknown MFA state", func(t *testing.T) {
		preferenceExec(t, ctx, pool, `DELETE FROM identity_mfa.factor_authorities`)
		if got, err := reader.Read(ctx, passkey, key); got != (i18n.Preference{}) || !errors.As(err, new(i18n.PreferenceDeniedError)) {
			t.Fatal("missing MFA authority was inferred to be empty", err)
		}
	})
	var updates, audits, outbox int
	if err := pool.Raw().QueryRow(ctx, `SELECT (SELECT count(*) FROM identity_i18n.preference_updates), (SELECT count(*) FROM preference_test_audits), (SELECT count(*) FROM preference_test_outbox)`).Scan(&updates, &audits, &outbox); err != nil || updates != 1 || audits != 1 || outbox != 1 {
		t.Fatal("read-only use changed preference, audit or lifecycle history", err)
	}
}

func preferencePasskeyFixture(t *testing.T, ctx context.Context, pool *database.Pool, c PreferenceStoreConfig, password PreferenceCredentials) (authentication.BearerCredential, PasskeyPreferenceReaderConfig) {
	t.Helper()
	for _, source := range []migrations.Source{mfapg.MigrationSource{Version: 32}, passkeypg.MigrationSource{}} {
		history, err := source.Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, step := range history {
			preferenceExec(t, ctx, pool, step.UpSQL())
		}
	}
	preferenceExec(t, ctx, pool, `INSERT INTO identity.credential_references(tenant_id,user_id,credential_id,kind,owner,version,enabled) VALUES('locale-tenant','locale-user','locale-passkey',2,'passkey',1,true);
INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields) VALUES(decode(repeat('03',16),'hex'),'locale-tenant','identity.password.signup',decode(repeat('01',32),'hex'),1,decode('01','hex'));
INSERT INTO identity.commands(command_id,tenant_id,purpose) VALUES(decode(repeat('03',16),'hex'),'locale-tenant','identity.password.signup');
INSERT INTO identity_mfa.factor_authorities VALUES('locale-tenant','locale-user',1,0,decode(repeat('03',16),'hex'),'identity.password.signup');
INSERT INTO identity_passkey.relying_parties(rp_namespace,rp_id) VALUES('locale-rp','locale.example');
INSERT INTO identity_passkey.user_handles(rp_namespace,tenant_id,user_id,user_handle,authority_version) VALUES('locale-rp','locale-tenant','locale-user',decode(repeat('01',32),'hex'),1);
INSERT INTO identity_passkey.credentials(rp_namespace,tenant_id,user_id,reference_id,credential_id,version,state,created_at) VALUES('locale-rp','locale-tenant','locale-user','locale-passkey',decode(repeat('02',64),'hex'),1,'active',clock_timestamp())`)
	passwords, err := sessionpg.NewSessionService(pool, c.Session)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := session.ParseToken(password.Bearer.Token())
	if err != nil {
		t.Fatal(err)
	}
	credential, err := session.NewCredential(session.CredentialCookie, parsed)
	if err != nil {
		t.Fatal(err)
	}
	observed, err := passwords.Get(ctx, session.GetRequest{TenantID: "locale-tenant", Credential: credential})
	if err != nil || !observed.Authenticated {
		t.Fatal("original native password session missing", err)
	}
	spec, err := observed.Session.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	token, err := session.NewToken(32)
	if err != nil {
		t.Fatal(err)
	}
	wire, err := token.Reveal()
	if err != nil {
		t.Fatal(err)
	}
	spec.SessionID = "locale-passkey-session"
	spec.Authentication.CredentialID = "locale-passkey"
	spec.Authentication.Proof.Method = "passkey"
	spec.Authentication.Proof.Assurance = authenticationv3.AssurancePhishingResistant
	spec.Lookup, err = token.Digest(c.Session.Validation.LookupKeys[0], string(spec.TenantID))
	if err != nil {
		t.Fatal(err)
	}
	vector, err := spec.Authority.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	keys, err := sessionpg.SessionAuthorityKeys(spec.TenantID, spec.UserID, spec.FamilyID, spec.SessionID)
	if err != nil {
		t.Fatal(err)
	}
	factorKey, err := mfapg.FactorAuthorityKey(spec.TenantID, spec.UserID)
	if err != nil {
		t.Fatal(err)
	}
	passkeyKey, err := passkeypg.PasskeyAuthorityKey("locale-rp", spec.TenantID, spec.UserID)
	if err != nil {
		t.Fatal(err)
	}
	vector.Session = session.AuthorityBinding{ScopeKey: keys.Session, Version: 1}
	vector.Factor = session.OptionalAuthorityBinding{Present: true, Binding: session.AuthorityBinding{ScopeKey: factorKey, Version: 1}}
	vector.Passkey = session.OptionalAuthorityBinding{Present: true, Binding: session.AuthorityBinding{ScopeKey: passkeyKey, Version: 1}}
	spec.Authority, err = session.NewAuthoritySnapshot(vector)
	if err != nil {
		t.Fatal(err)
	}
	record, err := session.NewSession(spec)
	if err != nil {
		t.Fatal(err)
	}
	var original []byte
	if err := pool.Raw().QueryRow(ctx, `SELECT record::text FROM locale_sessions.sessions WHERE session_id='locale-session'`).Scan(&original); err != nil {
		t.Fatal(err)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(original, &fields); err != nil {
		t.Fatal(err)
	}
	delete(fields, "CSRF")
	for key, value := range map[string]any{"Schema": 1, "SessionID": spec.SessionID, "Authentication": spec.Authentication, "Lookup": spec.Lookup, "Authority": vector} {
		encoded, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		fields[key] = encoded
	}
	payload, err := json.Marshal(fields)
	if err != nil {
		t.Fatal(err)
	}
	lifetime, err := record.Lifetime(c.Clock.Now())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO locale_sessions.sessions(tenant_id,session_id,user_id,family_id,version,family_version,state,digest_version,digest,expires_at,record) VALUES($1,$2,$3,$4,1,1,'active',$5,$6,$7,$8)`, string(spec.TenantID), spec.SessionID, string(spec.UserID), spec.FamilyID, int64(spec.Lookup.KeyVersion), spec.Lookup.Sum[:], lifetime.ExpiresAt.Format("2006-01-02T15:04:05.000000000Z"), payload); err != nil {
		t.Fatal(err)
	}
	owner, err := passkeypg.NewSessionAuthority(pool, passkeypg.SessionAuthorityConfig{TenantID: spec.TenantID, RPNamespace: "locale-rp", RPID: "locale.example", MaximumDuration: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	profile := c.Session.Profile
	return authentication.NewBearerCredential(wire), PasskeyPreferenceReaderConfig{
		Authorization: c.Authorization, Clock: c.Clock, PolicyVersion: c.PolicyVersion, MaximumDuration: time.Second,
		Session: sessionpg.PasskeySessionServiceConfig{Repository: c.Session.Repository, Validation: c.Session.Validation, Authority: owner, Profile: sessionpg.PasskeyAdmissionConfig{GlobalAuthorityID: profile.GlobalAuthorityID, PolicyNamespace: profile.PolicyNamespace, Audience: profile.Audience, RPNamespace: "locale-rp"}},
	}
}
