//go:build integration

package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	authentication "github.com/faustbrian/go-authentication/v2"
	authenticationv3 "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-identity/i18n"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	database "github.com/faustbrian/go-postgres"
)

// Stored owner projections exercise real native admission, not device possession
// or issuance. Genuine issuance is covered by the Reference device-use journey.
func TestTrustedDevicePreferenceReaderUsesNativeScopedReadOnlyAuthority(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	pool, c, password := preferenceFixture(t, ctx)
	writer, err := NewPreferenceStore(pool, c, password)
	if err != nil {
		t.Fatal(err)
	}
	bearer := preferenceTrustedDeviceStoredSession(t, ctx, pool, c, password)
	config := TrustedDevicePreferenceReaderConfig{Session: c.Session, Authorization: c.Authorization, Clock: c.Clock, PolicyVersion: c.PolicyVersion, MaximumDuration: time.Second}
	reader, err := NewTrustedDevicePreferenceReader(pool, config)
	if err != nil {
		t.Fatal("construct native device-session reader", err)
	}
	key := i18n.PreferenceKey{TenantID: "locale-tenant", SubjectID: "locale-user"}
	if got, err := reader.Read(ctx, bearer, key); got != (i18n.Preference{}) || !errors.As(err, new(i18n.PreferenceNotFoundError)) {
		t.Fatal("authoritative absence became a persisted fallback", err)
	}
	assertDeadline := func(t *testing.T) {
		t.Helper()
		changed := config
		now := c.Clock.Now()
		changed.Clock = &preferenceReadClock{Clock: c.Clock, values: []time.Time{now, now, now.Add(time.Hour)}}
		current, err := NewTrustedDevicePreferenceReader(pool, changed)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := current.Read(ctx, bearer, key); got != (i18n.Preference{}) || !errors.As(err, new(i18n.PreferenceDeniedError)) {
			t.Fatal("expired original observation disclosed a preference or absence", err)
		}
	}
	t.Run("original deadline after absence", assertDeadline)
	want, err := writer.SetPreference(ctx, i18n.PreferenceCommand{Key: key, Locale: "fi", ConsentNoticeVersion: 7, CommandID: "AQAAAAAAAAAAAAAAAAAAAA"})
	if err != nil {
		t.Fatal("persist original authenticated preference", err)
	}
	if got, err := reader.Read(ctx, bearer, key); err != nil || got != want {
		t.Fatal("native device-session reader did not return exact durable preference", err)
	}
	restarted, err := NewTrustedDevicePreferenceReader(pool, config)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := restarted.Read(ctx, bearer, key); err != nil || got != want {
		t.Fatal("restarted reader lost durable preference", err)
	}
	t.Run("original deadline after lookup", assertDeadline)
	for name, invalidate := range map[string]func(*TrustedDevicePreferenceReaderConfig){
		"missing policy":      func(c *TrustedDevicePreferenceReaderConfig) { c.Authorization = nil },
		"missing clock":       func(c *TrustedDevicePreferenceReaderConfig) { c.Clock = nil },
		"missing revision":    func(c *TrustedDevicePreferenceReaderConfig) { c.PolicyVersion = 0 },
		"unbounded duration":  func(c *TrustedDevicePreferenceReaderConfig) { c.MaximumDuration = 0 },
		"excessive duration":  func(c *TrustedDevicePreferenceReaderConfig) { c.MaximumDuration = 6 * time.Second },
		"nonpassword profile": func(c *TrustedDevicePreferenceReaderConfig) { c.Session.Profile.AuthenticationMethod = "oauth" },
	} {
		t.Run(name, func(t *testing.T) {
			invalid := config
			invalidate(&invalid)
			if got, err := NewTrustedDevicePreferenceReader(pool, invalid); got != nil || !errors.As(err, new(i18n.PreferenceInputError)) {
				t.Fatal("invalid native device-session composition accepted", err)
			}
		})
	}
	for name, target := range map[string]i18n.PreferenceKey{
		"foreign tenant":  {TenantID: "foreign", SubjectID: key.SubjectID},
		"foreign subject": {TenantID: key.TenantID, SubjectID: "foreign"},
	} {
		t.Run(name, func(t *testing.T) {
			if got, err := reader.Read(ctx, bearer, target); got != (i18n.Preference{}) || !errors.As(err, new(i18n.PreferenceDeniedError)) {
				t.Fatal("cross-scope preference disclosed", err)
			}
		})
	}
	if got, err := reader.Read(ctx, password.Bearer, key); got != (i18n.Preference{}) || !errors.As(err, new(i18n.PreferenceDeniedError)) {
		t.Fatal("device-only reader fell back to ordinary password", err)
	}
	defaultReader, err := NewPasswordMFAPreferenceReader(pool, PasswordMFAPreferenceReaderConfig{Session: c.Session, Authorization: c.Authorization, Clock: c.Clock, PolicyVersion: c.PolicyVersion, MaximumDuration: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if got, err := defaultReader.Read(ctx, bearer, key); got != (i18n.Preference{}) || !errors.As(err, new(i18n.PreferenceDeniedError)) {
		t.Fatal("default password/MFA selection admitted a device session", err)
	}
	for name, change := range map[string]struct{ deny, reset string }{
		"session":                 {`UPDATE locale_sessions.sessions SET state='revoked' WHERE session_id='locale-device-session'`, `UPDATE locale_sessions.sessions SET state='active' WHERE session_id='locale-device-session'`},
		"family":                  {`UPDATE locale_sessions.families SET state='revoked'`, `UPDATE locale_sessions.families SET state='active'`},
		"credential":              {`UPDATE identity.credential_references SET enabled=false`, `UPDATE identity.credential_references SET enabled=true`},
		"authorization authority": {`UPDATE authorization_subject_authorities SET version=2`, `UPDATE authorization_subject_authorities SET version=1`},
		"user":                    {`UPDATE identity.users SET status='deleted'`, `UPDATE identity.users SET status='active'`},
		"closed preference":       {`UPDATE identity_i18n.preferences SET closed=true`, `UPDATE identity_i18n.preferences SET closed=false`},
		"factor generation":       {`UPDATE identity_mfa.factor_authorities SET version=2`, `UPDATE identity_mfa.factor_authorities SET version=1`},
		"factor enrollment":       {`UPDATE identity_mfa.totp_factors SET enrollment_version=2`, `UPDATE identity_mfa.totp_factors SET enrollment_version=1`},
		"no active factor":        {`UPDATE identity_mfa.factor_authorities SET active_factors=0`, `UPDATE identity_mfa.factor_authorities SET active_factors=1`},
	} {
		t.Run(name, func(t *testing.T) {
			preferenceExec(t, ctx, pool, change.deny)
			defer preferenceExec(t, ctx, pool, change.reset)
			if got, err := reader.Read(ctx, bearer, key); got != (i18n.Preference{}) || !errors.As(err, new(i18n.PreferenceDeniedError)) {
				t.Fatal("withdrawn current native authority disclosed preference", err)
			}
		})
	}
	t.Run("revision mismatch", func(t *testing.T) {
		changed := config
		changed.PolicyVersion++
		current, err := NewTrustedDevicePreferenceReader(pool, changed)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := current.Read(ctx, bearer, key); got != (i18n.Preference{}) || !errors.As(err, new(i18n.PreferenceUnavailableError)) {
			t.Fatal("unmatched current policy revision disclosed preference", err)
		}
	})
	t.Run("caller cancellation", func(t *testing.T) {
		canceled, stop := context.WithCancel(ctx)
		stop()
		if got, err := reader.Read(canceled, bearer, key); got != (i18n.Preference{}) || !errors.Is(err, context.Canceled) {
			t.Fatal("canceled read disclosed preference", err)
		}
	})
	var updates, audits, outbox int
	if err := pool.Raw().QueryRow(ctx, `SELECT (SELECT count(*) FROM identity_i18n.preference_updates), (SELECT count(*) FROM preference_test_audits), (SELECT count(*) FROM preference_test_outbox)`).Scan(&updates, &audits, &outbox); err != nil || updates != 1 || audits != 1 || outbox != 1 {
		t.Fatal("read-only use changed preference, audit or lifecycle history", err)
	}
}

func preferenceTrustedDeviceStoredSession(t *testing.T, ctx context.Context, pool *database.Pool, c PreferenceStoreConfig, password PreferenceCredentials) authentication.BearerCredential {
	t.Helper()
	for _, source := range []migrations.Source{
		sessionpg.OTPMigrationSource{Schema: "locale_sessions", Version: 32},
		sessionpg.CredentialContinuationMigrationSource{Schema: "locale_sessions", Version: 33},
		sessionpg.MagicLinkMigrationSource{Schema: "locale_sessions", Version: 34},
		sessionpg.MFAMigrationSource{Schema: "locale_sessions", Version: 35},
		sessionpg.TrustedDeviceRecordMigrationSource{Schema: "locale_sessions", Version: 36, PreviousConstraint: "session_record_binding_v6"},
		mfapg.TOTPFactorMigrationSource{Base: mfapg.MigrationSource{Version: 39}, Version: 40},
	} {
		history, err := source.Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, step := range history {
			preferenceExec(t, ctx, pool, step.UpSQL())
		}
	}
	preferenceExec(t, ctx, pool, `INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields) VALUES(decode(repeat('03',16),'hex'),'locale-tenant','identity.password.signup',decode(repeat('01',32),'hex'),1,decode('01','hex'));
INSERT INTO identity.commands(command_id,tenant_id,purpose) VALUES(decode(repeat('03',16),'hex'),'locale-tenant','identity.password.signup');
INSERT INTO identity_mfa.factor_authorities VALUES('locale-tenant','locale-user',1,1,decode(repeat('03',16),'hex'),'identity.password.signup');
INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields) VALUES(decode(repeat('04',16),'hex'),'locale-tenant','identity.mfa.enable',decode(repeat('01',32),'hex'),1,decode('01','hex'));
INSERT INTO identity.commands(command_id,tenant_id,purpose) VALUES(decode(repeat('04',16),'hex'),'locale-tenant','identity.mfa.enable');
INSERT INTO identity_mfa.totp_factors(tenant_id,user_id,factor_id,state,enrollment_version,row_version,algorithm,digits,period_seconds,skew_steps,issuer,encrypted_secret,created_command_id,created_purpose,created_at,enrollment_expires_at,confirmed_at) VALUES('locale-tenant','locale-user','BgYGBgYGBgYGBgYGBgYGBg',2,1,1,'SHA1',6,30,1,'locale',decode('01','hex'),decode(repeat('04',16),'hex'),'identity.mfa.enable',clock_timestamp()-interval '1 minute',clock_timestamp()+interval '1 minute',clock_timestamp())`)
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
		t.Fatal("original password session unavailable", err)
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
	spec.SessionID = "locale-device-session"
	spec.Lookup, err = token.Digest(c.Session.Validation.LookupKeys[0], string(spec.TenantID))
	if err != nil {
		t.Fatal(err)
	}
	// The native session owner treats device-check expiry as historical after
	// issuance. Keep the ordinary session current after that check has expired.
	spec.IssuedAt = spec.IssuedAt.Add(-2 * time.Minute)
	spec.Authentication.Proof.IssuedAt = spec.IssuedAt.Add(-time.Minute)
	spec.Authentication.Proof.ExpiresAt = spec.IssuedAt.Add(time.Minute)
	spec.Authentication.Kind = session.AuthenticationTrustedDevice
	spec.Authentication.Proof.ID = authenticationv3.ProofID("AwMDAwMDAwMDAwMDAwMDAw")
	spec.Authentication.Proof.Purpose = session.PasswordMFAPrimaryPurpose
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
	vector.Session = session.AuthorityBinding{ScopeKey: keys.Session, Version: 1}
	vector.Factor = session.OptionalAuthorityBinding{Present: true, Binding: session.AuthorityBinding{ScopeKey: factorKey, Version: 1}}
	spec.Authority, err = session.NewAuthoritySnapshot(vector)
	if err != nil {
		t.Fatal(err)
	}
	remember, err := spec.Remember.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	metadata := session.TrustedDeviceAuthenticationSpec{
		TenantID: spec.TenantID, UserID: spec.UserID,
		CommandID: "BAQEBAQEBAQEBAQEBAQEBA", PrimaryCommandID: "AwMDAwMDAwMDAwMDAwMDAw",
		ContinuationID: "BQUFBQUFBQUFBQUFBQUFBQ", ContinuationScopeDigest: [32]byte{1}, ContinuationVersion: 1,
		DeviceID: "BwcHBwcHBwcHBwcHBwcHBw", DeviceOriginCommandID: "CAgICAgICAgICAgICAgICA", DeviceVersion: 1,
		FactorID: "BgYGBgYGBgYGBgYGBgYGBg", EnrollmentVersion: 1, FactorAuthorityVersion: 1,
		Remember: remember, CheckedAt: spec.IssuedAt, ValidUntil: spec.Authentication.Proof.ExpiresAt,
	}
	device, err := session.NewTrustedDeviceAuthentication(metadata)
	if err != nil {
		t.Fatal(err)
	}
	record, err := session.NewSessionWithTrustedDevice(spec, device)
	if err != nil {
		t.Fatal(err)
	}
	payload, err := json.Marshal(map[string]any{"Schema": 21, "SessionID": spec.SessionID, "FamilyID": spec.FamilyID, "TenantID": spec.TenantID, "UserID": spec.UserID, "Audience": spec.Audience, "Version": spec.Version, "FamilyVersion": spec.FamilyVersion, "Remember": remember, "Authority": vector, "Lookup": spec.Lookup, "Authentication": spec.Authentication, "IssuedAt": spec.IssuedAt, "LastActivityAt": spec.LastActivityAt, "TrustedDevice": metadata})
	if err != nil {
		t.Fatal(err)
	}
	lifetime, err := record.Lifetime(c.Clock.Now())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO locale_sessions.sessions(tenant_id,session_id,user_id,family_id,version,family_version,state,digest_version,digest,expires_at,record) VALUES($1,$2,$3,$4,1,1,'active',$5,$6,$7,$8)`, string(spec.TenantID), spec.SessionID, string(spec.UserID), spec.FamilyID, int64(spec.Lookup.KeyVersion), spec.Lookup.Sum[:], lifetime.ExpiresAt.Format("2006-01-02T15:04:05.000000000Z"), payload); err != nil {
		t.Fatal("persist native trusted-device session projection", err)
	}
	return authentication.NewBearerCredential(wire)
}
