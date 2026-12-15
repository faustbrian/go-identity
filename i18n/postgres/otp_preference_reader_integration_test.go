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
	authority "github.com/faustbrian/go-authorization/v3/postgres"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/i18n"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	database "github.com/faustbrian/go-postgres"
)

// This proves the preference adapter against the real native primary reader and
// an explicitly stored complete OTP record, not public OTP Send/Signin issuance.
func TestOTPPreferenceReaderUsesNativeScopedReadOnlyAuthority(t *testing.T) {
	for _, kind := range []identity.IdentifierKind{identity.IdentifierEmail, identity.IdentifierPhone} {
		t.Run(string(kind), func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
			defer cancel()
			pool, c, password := preferenceFixture(t, ctx)
			bearer := preferenceOTPStoredSession(t, ctx, pool, c, kind)
			config := OTPPreferenceReaderConfig{
				Session: sessionpg.OTPSessionServiceConfig{Repository: c.Session.Repository, Validation: c.Session.Validation,
					Profile: sessionpg.OTPAdmissionConfig{GlobalAuthorityID: c.Session.Profile.GlobalAuthorityID, PolicyNamespace: c.Session.Profile.PolicyNamespace, Audience: c.Session.Profile.Audience}},
				Authorization: c.Authorization, Clock: c.Clock, PolicyVersion: c.PolicyVersion, MaximumDuration: time.Second,
			}
			reader, err := NewOTPPreferenceReader(pool, config)
			if err != nil {
				t.Fatal("construct native OTP read-only owner", err)
			}
			key := i18n.PreferenceKey{TenantID: "locale-tenant", SubjectID: "locale-user"}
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
				current, err := NewOTPPreferenceReader(pool, changed)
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
				t.Fatal("OTP reader did not return exact durable preference", err)
			}
			t.Run("original deadline after lookup", assertExpired)
			t.Run("reconstructed reader", func(t *testing.T) {
				restarted, err := NewOTPPreferenceReader(pool, config)
				if err != nil {
					t.Fatal(err)
				}
				if got, err := restarted.Read(ctx, bearer, key); err != nil || got != want {
					t.Fatal("reconstructed reader lost durable preference", err)
				}
			})
			t.Run("password is not OTP", func(t *testing.T) {
				if got, err := reader.Read(ctx, password.Bearer, key); got != (i18n.Preference{}) || !errors.As(err, new(i18n.PreferenceDeniedError)) {
					t.Fatal("OTP owner implicitly admitted password", err)
				}
			})
			t.Run("OTP is not password", func(t *testing.T) {
				legacy, err := NewPreferenceStore(pool, c, PreferenceCredentials{Bearer: bearer, CSRF: password.CSRF})
				if err != nil {
					t.Fatal(err)
				}
				if got, err := legacy.GetPreference(ctx, key); got != (i18n.Preference{}) || !errors.As(err, new(i18n.PreferenceDeniedError)) {
					t.Fatal("password-only preference owner implicitly admitted OTP", err)
				}
			})
			t.Run("disabled password credential does not revoke OTP", func(t *testing.T) {
				preferenceExec(t, ctx, pool, `UPDATE identity.credential_references SET enabled=false`)
				defer preferenceExec(t, ctx, pool, `UPDATE identity.credential_references SET enabled=true`)
				if got, err := reader.Read(ctx, bearer, key); err != nil || got != want {
					t.Fatal("OTP locale read depended on a password credential", err)
				}
			})
			for name, invalidate := range map[string]func(*OTPPreferenceReaderConfig){
				"missing policy":     func(c *OTPPreferenceReaderConfig) { c.Authorization = nil },
				"missing clock":      func(c *OTPPreferenceReaderConfig) { c.Clock = nil },
				"missing revision":   func(c *OTPPreferenceReaderConfig) { c.PolicyVersion = 0 },
				"unbounded duration": func(c *OTPPreferenceReaderConfig) { c.MaximumDuration = 0 },
				"excessive duration": func(c *OTPPreferenceReaderConfig) { c.MaximumDuration = 6 * time.Second },
				"foreign audience":   func(c *OTPPreferenceReaderConfig) { c.Session.Profile.Audience = "foreign" },
			} {
				t.Run(name, func(t *testing.T) {
					invalid := config
					invalidate(&invalid)
					if got, err := NewOTPPreferenceReader(pool, invalid); got != nil || !errors.As(err, new(i18n.PreferenceInputError)) {
						t.Fatal("invalid native OTP reader composition was accepted", err)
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
					t.Fatal("nil context reached native OTP read", err)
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
				"identifier epoch":        {`UPDATE identity.users SET identifier_version=2`, `UPDATE identity.users SET identifier_version=1`},
				"authorization authority": {`UPDATE authorization_subject_authorities SET version=2`, `UPDATE authorization_subject_authorities SET version=1`},
				"user":                    {`UPDATE identity.users SET status='deleted'`, `UPDATE identity.users SET status='active'`},
				"closed preference":       {`UPDATE identity_i18n.preferences SET closed=true`, `UPDATE identity_i18n.preferences SET closed=false`},
			} {
				t.Run(name, func(t *testing.T) {
					preferenceExec(t, ctx, pool, change.deny)
					defer preferenceExec(t, ctx, pool, change.reset)
					if got, err := reader.Read(ctx, bearer, key); got != (i18n.Preference{}) || !errors.As(err, new(i18n.PreferenceDeniedError)) {
						t.Fatal("current native OTP authority denial disclosed stored preference", err)
					}
				})
			}
			t.Run("revision mismatch", func(t *testing.T) {
				changed := config
				changed.PolicyVersion++
				other, err := NewOTPPreferenceReader(pool, changed)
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
			var updates, audits, outbox int
			if err := pool.Raw().QueryRow(ctx, `SELECT (SELECT count(*) FROM identity_i18n.preference_updates), (SELECT count(*) FROM preference_test_audits), (SELECT count(*) FROM preference_test_outbox)`).Scan(&updates, &audits, &outbox); err != nil || updates != 1 || audits != 1 || outbox != 1 {
				t.Fatal("read-only use changed preference, audit or lifecycle history", err)
			}
		})
	}
}

func preferenceOTPStoredSession(t *testing.T, ctx context.Context, pool *database.Pool, c PreferenceStoreConfig, kind identity.IdentifierKind) authentication.BearerCredential {
	t.Helper()
	history, err := (sessionpg.OTPMigrationSource{Schema: "locale_sessions", Version: 32}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range history {
		preferenceExec(t, ctx, pool, step.UpSQL())
	}
	const identifier = "01ARZ3NDEKTSV4RRFFQ69G5FAV"
	canonical := "locale-otp@example.test"
	if kind == identity.IdentifierPhone {
		canonical = "+358401234567"
	}
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.identifiers(tenant_id,user_id,identifier_id,kind,canonical_value,verified,is_primary,version,verification_state,verification_version,verified_at) VALUES('locale-tenant','locale-user',$1,$2,$3,true,true,1,2,1,clock_timestamp())`, identifier, string(kind), canonical); err != nil {
		t.Fatal(err)
	}
	now := c.Clock.Now().UTC().Truncate(time.Microsecond)
	token, err := session.NewToken(32)
	if err != nil {
		t.Fatal(err)
	}
	wire, err := token.Reveal()
	if err != nil {
		t.Fatal(err)
	}
	digest, err := token.Digest(c.Session.Validation.LookupKeys[0], "locale-tenant")
	if err != nil {
		t.Fatal(err)
	}
	remember, err := session.ResolveRememberPolicy(session.BrowserSession, session.LifetimeConfig{Default: session.BrowserSession, AbsoluteTTL: time.Hour, IdleTTL: 30 * time.Minute, RefreshAfter: 15 * time.Minute, FreshFor: 15 * time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	keys, err := kernel.KernelAuthorityKeys(kernel.DirectoryAuthorityQuery{GlobalAuthorityID: "locale-deployment", TenantID: "locale-tenant"}, "locale-user")
	if err != nil {
		t.Fatal(err)
	}
	sk, err := sessionpg.SessionAuthorityKeys("locale-tenant", "locale-user", "locale-otp-family", "locale-otp-session")
	if err != nil {
		t.Fatal(err)
	}
	policyKey, err := (authority.AuthorityScope{TenantID: "locale-tenant", SubjectID: "locale-user", PolicyNamespace: "users"}).Key()
	if err != nil {
		t.Fatal(err)
	}
	binding := func(key string) session.AuthorityBinding { return session.AuthorityBinding{ScopeKey: key, Version: 1} }
	vector, err := session.NewAuthoritySnapshot(session.AuthoritySnapshotSpec{Global: binding(keys.Global), Tenant: binding(keys.Tenant), User: binding(keys.User), Identifier: binding(keys.Identifier), Credential: binding(keys.Credential), SessionFamily: binding(sk.Family), Session: binding(sk.Session), Authorization: binding(policyKey)})
	if err != nil {
		t.Fatal(err)
	}
	metadata, err := session.NewOTPAuthentication(session.OTPAuthenticationSpec{CommandID: "AQEBAQEBAQEBAQEBAQEBAQ", SendCommandID: "AgICAgICAgICAgICAgICAg", ChallengeID: "locale-otp-challenge", AttemptID: "AwMDAwMDAwMDAwMDAwMDAw", IdentifierID: identifier, IdentifierKind: kind, IdentifierVersion: 1, VerificationVersion: 1, AuthenticatedAt: now.Add(-3 * time.Minute), ValidUntil: now.Add(-time.Minute)})
	if err != nil {
		t.Fatal(err)
	}
	spec := session.SessionSpec{TenantID: "locale-tenant", UserID: "locale-user", SessionID: "locale-otp-session", FamilyID: "locale-otp-family", Audience: "locale-app", Version: 1, FamilyVersion: 1, Remember: remember, Authority: vector, Lookup: digest, IssuedAt: now.Add(-2 * time.Minute), LastActivityAt: now, Authentication: session.AuthenticationMetadata{Kind: session.AuthenticationOTP}}
	record, err := session.NewSessionWithOTP(spec, metadata)
	if err != nil {
		t.Fatal(err)
	}
	rp, _ := remember.Bindings()
	av, _ := vector.Bindings()
	otp, _ := metadata.Bindings()
	payload, err := json.Marshal(struct {
		Schema                   uint32
		SessionID, FamilyID      string
		TenantID                 identity.TenantID
		UserID                   identity.UserID
		Audience                 string
		Version, FamilyVersion   uint64
		Remember                 session.RememberPolicySpec
		Authority                session.AuthoritySnapshotSpec
		Lookup                   session.TokenDigest
		Authentication           session.AuthenticationMetadata
		IssuedAt, LastActivityAt time.Time
		OTP                      session.OTPAuthenticationSpec
	}{3, spec.SessionID, spec.FamilyID, spec.TenantID, spec.UserID, spec.Audience, 1, 1, rp, av, digest, spec.Authentication, spec.IssuedAt, now, otp})
	if err != nil {
		t.Fatal(err)
	}
	lifetime, err := record.Lifetime(now)
	if err != nil {
		t.Fatal(err)
	}
	const layout = "2006-01-02T15:04:05.000000000Z"
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO locale_sessions.families(tenant_id,family_id,user_id,version,state,issued_at) VALUES('locale-tenant','locale-otp-family','locale-user',1,'active',$1)`, spec.IssuedAt.Format(layout)); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO locale_sessions.sessions(tenant_id,session_id,user_id,family_id,version,family_version,state,digest_version,digest,expires_at,record) VALUES('locale-tenant','locale-otp-session','locale-user','locale-otp-family',1,1,'active',$1,$2,$3,$4)`, int64(digest.KeyVersion), digest.Sum[:], lifetime.ExpiresAt.Format(layout), payload); err != nil {
		t.Fatal(err)
	}
	return authentication.NewBearerCredential(wire)
}
