//go:build integration

package postgres

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"reflect"
	"testing"
	"time"

	auditpg "github.com/faustbrian/go-audit/postgres"
	bearer "github.com/faustbrian/go-authentication/v2"
	auth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	authoritypg "github.com/faustbrian/go-authorization/v3/postgres"
	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/otp"
	"github.com/faustbrian/go-identity/phone"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/jackc/pgx/v5"
)

func TestPhoneSignupVerifyPostgresActualSendAndSession(t *testing.T) {
	for _, mode := range []string{"browser", "persistent", "wrong-code", "expired-original", "occupied-after-send", "session-write-failure", "creation-event-write-failure"} {
		t.Run(mode, func(t *testing.T) {
			ctx, db, pool, config, crypto := phoneSignupSendDatabaseFixture(t)
			creation := kernel.PhoneSignupCreationOnlineMigrationSource{Base: kernel.PasskeyRegistrationMigrationSource{
				Base: kernel.PasswordSignupAcceptanceMigrationSource{Base: kernel.PasswordRegistrationMigrationSource{Base: kernel.MigrationSource{}, Version: 20}, Version: 21}, Version: 22}, Version: 23, ValidationVersion: 24}
			issue := sessionpg.IssueMigrationSource{Base: sessionpg.RevocationMigrationSource{Base: sessionpg.MigrationSource{Schema: "session_store", Version: 200}, Version: 202}, Version: 203}
			for _, source := range []migrations.Source{creation, ConsumingMigrationSource{Schema: "otp_store", Version: 105}, issue,
				sessionpg.PreAuthReleaseMigrationSource{Schema: "session_store", Version: 204}, sessionpg.CSRFMigrationSource{Schema: "session_store", Version: 205},
				sessionpg.OTPMigrationSource{Schema: "session_store", Version: 206}, sessionpg.OTPIssueMigrationSource{Schema: "session_store", Version: 207},
				sessionpg.PhoneSignupIssuanceMigrationSource{Schema: "session_store", Version: 208, ValidationVersion: 209, PreviousConstraint: "session_issuances_purpose_v2"}} {
				history, err := source.Load(ctx)
				if err != nil {
					t.Fatal(err)
				}
				for _, step := range history {
					if step.Version() < 20 || step.Version() == 200 {
						continue
					}
					var applyErr error
					switch step.Version() {
					case creation.Version, creation.ValidationVersion, 208, 209:
						// Use separate real transactions for the lock-bounded steps.
						applyErr = pgx.BeginFunc(ctx, db, func(tx pgx.Tx) error {
							_, err := tx.Exec(ctx, step.UpSQL())
							return err
						})
					default:
						_, applyErr = db.Exec(ctx, step.UpSQL())
					}
					if applyErr != nil {
						t.Fatal("signup consuming migration", step.Version(), applyErr)
					}
				}
			}
			authorityMigration, err := authoritypg.AuthoritySchemaMigration(300)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := db.Exec(ctx, authorityMigration.Up); err != nil {
				t.Fatal(err)
			}
			numbers, err := phone.NewNumberPolicy(phone.NumberPolicySpec{Profile: phone.CurrentNumberProfile(), MaximumInputBytes: 128})
			if err != nil {
				t.Fatal(err)
			}
			sink, err := auditpg.New(pool.Raw(), auditpg.Config{})
			if err != nil {
				t.Fatal(err)
			}
			config.Risk, _ = phoneSignupSendRisk(t, sink, nil)
			domain := kernel.PhoneEnrollmentDomainConfig{NormalizationProfile: numbers.Profile().ID, NormalizationVersion: numbers.Profile().Version,
				CurrentIdentifierKeyVersion: 1, RetainedIdentifierKeys: map[uint32][32]byte{1: {1}}, ReuseCooldown: time.Hour}
			sender, err := NewPhoneSignupSendService(pool, PhoneSignupSendConfig{Send: config, Numbers: numbers, Domain: domain}, crypto)
			if err != nil {
				t.Fatal(err)
			}
			if err := sender.Initialize(ctx); err != nil {
				t.Fatal(err)
			}
			key, _ := session.NewDigestKey(11, bytes.Repeat([]byte{0x79}, 32))
			csrf, _ := session.NewCSRFKey(12, bytes.Repeat([]byte{0x7a}, 32))
			cookiePolicy, _ := session.NewCookiePolicy(session.CookieConfig{Name: "__Host-session", SameSite: http.SameSiteStrictMode})
			c := SigninConfig{Coordinator: config.Coordinator, CurrentAttemptKeyVersion: 7,
				Session: sessionpg.Config{Schema: "session_store", MaximumDuration: time.Second},
				Profile: sessionpg.OTPAdmissionConfig{GlobalAuthorityID: "deployment", PolicyNamespace: "users", Audience: "service-a"},
				Issuer:  session.IssuerConfig{Clock: clock.System{}, MaximumDuration: 3 * time.Second, LookupKey: key, TokenSize: 32, Cookie: cookiePolicy}, CSRFKey: csrf}
			service, err := NewPhoneSignupVerifyService(sender, c)
			if err != nil {
				t.Fatal("native signup verification composition", err)
			}
			flowID, _ := identity.NewPreAuthTransactionID()
			cookie := bearer.NewBearerCredential("VVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVU")
			var now time.Time
			if err := db.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
				t.Fatal(err)
			}
			remember := rememberPolicyForNativeSignup(t)
			if mode == "persistent" {
				policy, _ := remember.Bindings()
				policy.Choice = session.PersistentSession
				remember, _ = session.NewRememberPolicy(policy)
			}
			original := session.PreAuthTransactionSpec{Binding: session.PreAuthBinding{ID: flowID, Intent: session.PreAuthIntent{TenantID: "AAAAAAAAAAAAAAAAAAAAAQ", Action: "identity.phone.verify",
				Origin: "https://identity.test", Nonce: [32]byte{1}, Remember: remember, PolicyID: config.PolicyID, PolicyVersion: config.PolicyVersion},
				IssuedAt: now.UTC().Truncate(time.Microsecond), ExpiresAt: now.UTC().Truncate(time.Microsecond).Add(5 * time.Minute)}, Cookie: session.TokenDigest{KeyVersion: 3}, Version: 1}
			if mode == "expired-original" {
				// Start near the end of a valid one-minute original browser flow.
				// Send caps the genuine challenge to this unchanged absolute expiry.
				original.Binding.IssuedAt = now.UTC().Truncate(time.Microsecond).Add(-55 * time.Second)
				original.Binding.ExpiresAt = original.Binding.IssuedAt.Add(time.Minute)
			}
			number, _ := numbers.Canonicalize(ctx, "+358401234567")
			original.Binding.Intent.IdentifierBinding, _ = phone.SignupIdentifierBinding(number, "AAAAAAAAAAAAAAAAAAAAAQ", config.IdentifierKey[:])
			transaction := phoneSignupOriginalWithCookie(t, original, cookie)
			preauth, _ := newPreAuthProfile(config.Store.PreAuth, config.Store.PreAuthCookieKeys)
			admissionInsert(t, ctx, db, preauth, transaction)
			flow, _ := otp.NewPreAuthSendFlow(flowID, cookie)
			idempotency, _ := identity.NewIdempotencyKey([]byte("native-signup-verification"))
			destination, _ := otp.NewDestinationInput("+358401234567")
			caller := authorization.DecisionContext{PolicyRevision: 9, Request: authorization.Request{Tenant: "AAAAAAAAAAAAAAAAAAAAAQ", Action: "identity.phone.send-verification",
				Subject: authorization.Subject{Kind: authorization.SubjectServiceAccount, ID: "AAAAAAAAAAAAAAAAAAAAAw"}, Resource: authorization.Resource{Type: "identity.request-admission", ID: "identity.phone.send-verification"}}}
			send := otp.SendRequest{TenantID: "AAAAAAAAAAAAAAAAAAAAAQ", Caller: caller, Flow: flow, Channel: otp.ChannelSMS, Purpose: otp.PurposePhoneVerification,
				Destination: destination, TargetID: "identity.phone.verify", Network: "192.0.2.8", Device: "signup-browser", IdempotencyKey: idempotency}
			sent, err := sender.Send(ctx, send)
			if err != nil || sent.Outcome != identity.CommitOutcomeCommitted {
				t.Fatal("legitimate original SMS send", err)
			}
			replay, err := sender.Send(ctx, send)
			if err != nil || replay != sent {
				t.Fatal("original SMS request replay", err)
			}
			raw, _ := base64.RawURLEncoding.DecodeString(string(sent.CommandID))
			message := persistedSendMessage(t, ctx, db, raw)
			code, _ := auth.NewOneTimeCode(message.Body)
			if mode == "wrong-code" {
				wrong := "000000"
				if message.Body == wrong {
					wrong = "000001"
				}
				code, _ = auth.NewOneTimeCode(wrong)
			}
			if mode == "expired-original" {
				// Let authoritative database time cross the original deadline;
				// neither immutable OTP custody nor the original browser is edited.
				if _, err := db.Exec(ctx, `SELECT pg_sleep(GREATEST(0,EXTRACT(EPOCH FROM expires_at::timestamptz-clock_timestamp()))+0.02)
FROM session_store.preauth_transactions WHERE tenant_id='AAAAAAAAAAAAAAAAAAAAAQ' AND flow_id=$1`, string(flowID)); err != nil {
					t.Fatal(err)
				}
			}
			if mode == "occupied-after-send" {
				if _, err := db.Exec(ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version) VALUES('AAAAAAAAAAAAAAAAAAAAAQ','existing','active',1);
INSERT INTO identity.identifiers(tenant_id,user_id,identifier_id,kind,canonical_value,verified,is_primary,version,verification_state,verification_version,verified_at)
VALUES('AAAAAAAAAAAAAAAAAAAAAQ','existing','existing-phone','phone','+358401234567',true,false,1,2,1,clock_timestamp())`); err != nil {
					t.Fatal(err)
				}
			}
			if mode == "session-write-failure" {
				if _, err := db.Exec(ctx, `CREATE SEQUENCE public.signup_late_failure_observed;
CREATE FUNCTION session_store.reject_signup_session() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF NOT EXISTS(SELECT 1 FROM identity.users u JOIN identity.identifiers i ON i.tenant_id=u.tenant_id AND i.user_id=u.user_id
  JOIN session_store.families f ON f.tenant_id=u.tenant_id AND f.user_id=u.user_id
  WHERE u.tenant_id=NEW.tenant_id AND u.user_id=NEW.user_id AND i.kind='phone' AND i.verified AND f.family_id=NEW.family_id)
 THEN RAISE EXCEPTION 'signup session failure was reached before its provisional creation'; END IF;
 PERFORM nextval('public.signup_late_failure_observed');
 RAISE EXCEPTION 'owned signup session write failure';
END; $$;
CREATE TRIGGER reject_signup_session BEFORE INSERT ON session_store.sessions FOR EACH ROW EXECUTE FUNCTION session_store.reject_signup_session()`); err != nil {
					t.Fatal(err)
				}
			}
			if mode == "creation-event-write-failure" {
				// This disposable database's second lifecycle insertion fails only
				// after the first event and complete native session are provisional.
				if _, err := db.Exec(ctx, `CREATE SEQUENCE public.signup_late_failure_observed;
CREATE FUNCTION public.reject_signup_creation_event() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE event jsonb; original_command bytea;
BEGIN
 IF NEW.topic <> 'user.created.v1' THEN RETURN NEW; END IF;
 event := convert_from(NEW.payload,'UTF8')::jsonb;
 IF event->>'operation_id' <> 'identity.phone.verify' OR event->>'tenant_id' <> 'AAAAAAAAAAAAAAAAAAAAAQ' THEN RETURN NEW; END IF;
 SELECT command_id INTO STRICT original_command FROM public.identity_outbox_bindings WHERE effect_id=NEW.id AND tenant_id='AAAAAAAAAAAAAAAAAAAAAQ' AND event_index=1;
 IF NOT EXISTS(SELECT 1 FROM public.identity_outbox_bindings b JOIN public.outbox_messages m ON m.id=b.effect_id
  WHERE b.tenant_id='AAAAAAAAAAAAAAAAAAAAAQ' AND b.command_id=original_command AND b.event_index=0 AND m.topic='identifier.verified.v1'
   AND convert_from(m.payload,'UTF8')::jsonb->>'user_id'=event->>'user_id')
 OR NOT EXISTS(SELECT 1 FROM session_store.session_issuances i JOIN session_store.sessions s ON s.tenant_id=i.tenant_id AND s.session_id=i.session_id
  JOIN session_store.families f ON f.tenant_id=i.tenant_id AND f.family_id=i.family_id
  WHERE i.tenant_id='AAAAAAAAAAAAAAAAAAAAAQ' AND i.command_id=original_command AND i.purpose='identity.phone.verify' AND i.user_id=event->>'user_id')
 THEN RAISE EXCEPTION 'signup failure was reached before its provisional effects'; END IF;
 PERFORM nextval('public.signup_late_failure_observed');
 RAISE EXCEPTION 'owned late signup creation-event failure';
END; $$;
CREATE TRIGGER reject_signup_creation_event BEFORE INSERT ON public.outbox_messages FOR EACH ROW EXECUTE FUNCTION public.reject_signup_creation_event()`); err != nil {
					t.Fatal(err)
				}
			}
			caller.Request.Action = "identity.phone.verify"
			caller.Request.Resource = authorization.Resource{Type: "identity.anonymous-flow", ID: authorization.ResourceID(flowID)}
			request := PhoneSignupVerifyRequest{TenantID: "AAAAAAAAAAAAAAAAAAAAAQ", Caller: caller, Flow: flow, SendCommandID: sent.CommandID, Code: code}
			result, err := service.Verify(ctx, request)
			success := mode == "browser" || mode == "persistent"
			if !success {
				if err == nil || result.SessionID != "" {
					t.Fatal("invalid original signup created a session", err)
				}
				if _, err := result.Issuance.Token.Reveal(); err == nil {
					t.Fatal("failed signup released bearer")
				}
				if _, err := result.CSRFToken.Reveal(); err == nil {
					t.Fatal("failed signup released CSRF")
				}
			} else {
				if err != nil || result.Issuance.CommitOutcome != identity.CommitOutcomeCommitted || result.SessionID == "" {
					t.Fatal("legitimate consuming signup did not commit", err)
				}
				record, err := result.Issuance.Session.Bindings()
				if err != nil || record.Remember != remember || record.UserID == "" {
					t.Fatal("original remember or prospective user lost", err)
				}
				verifyCommand, err := base64.RawURLEncoding.Strict().DecodeString(string(result.Issuance.CommandID))
				if err != nil {
					t.Fatal(err)
				}
				var auditSubject, auditTarget string
				if err := db.QueryRow(ctx, `SELECT subject_type,subject_id FROM audit.records WHERE action='identity.identifier.verify' AND correlation_id=$1`, string(result.Issuance.CommandID)).Scan(&auditSubject, &auditTarget); err != nil || auditSubject != "authentication_attempt" || auditTarget != string(result.Issuance.CommandID) {
					t.Fatal("created-account lifecycle changed the original anonymous verification audit", err)
				}
				type persistedEvent struct {
					index                      int
					id, topic, payload, digest string
				}
				readEvents := func() []persistedEvent {
					t.Helper()
					rows, err := db.Query(ctx, `SELECT b.event_index,m.id,m.topic,convert_from(m.payload,'UTF8'),encode(b.canonical_sha256,'hex')
FROM public.identity_outbox_bindings b JOIN public.outbox_messages m ON m.id=b.effect_id
WHERE b.tenant_id='AAAAAAAAAAAAAAAAAAAAAQ' AND b.command_id=$1 ORDER BY b.event_index`, verifyCommand)
					if err != nil {
						t.Fatal(err)
					}
					defer rows.Close()
					var events []persistedEvent
					for rows.Next() {
						var event persistedEvent
						if err := rows.Scan(&event.index, &event.id, &event.topic, &event.payload, &event.digest); err != nil {
							t.Fatal(err)
						}
						events = append(events, event)
					}
					if err := rows.Err(); err != nil {
						t.Fatal(err)
					}
					return events
				}
				events := readEvents()
				if len(events) != 2 {
					t.Fatal("signup did not persist both original lifecycle events", len(events))
				}
				var identifierID string
				if err := db.QueryRow(ctx, `SELECT identifier_id FROM identity.identifiers WHERE tenant_id='AAAAAAAAAAAAAAAAAAAAAQ' AND user_id=$1 AND kind='phone' AND verified`, string(record.UserID)).Scan(&identifierID); err != nil {
					t.Fatal(err)
				}
				for index, event := range events {
					var payload struct {
						ID            string `json:"id"`
						CommandID     string `json:"command_id"`
						TenantID      string `json:"tenant_id"`
						UserID        string `json:"user_id"`
						OperationID   string `json:"operation_id"`
						EventType     string `json:"event_type"`
						EventIndex    uint16 `json:"event_index"`
						SubjectType   string `json:"subject_type"`
						SubjectID     string `json:"subject_id"`
						BeforeVersion string `json:"before_version"`
						AfterVersion  string `json:"after_version"`
					}
					if err := json.Unmarshal([]byte(event.payload), &payload); err != nil {
						t.Fatal(err)
					}
					// Independent literal canonical-CBOR frame for the kernel's
					// lifecycle identity; both selected indices are small integers.
					frame := []byte("\xa4eclassilifecycleeindex")
					frame = append(frame, byte(index))
					frame = append(frame, []byte("gprofileuidentity-effect-id-v1jcommand_idv"+string(result.Issuance.CommandID))...)
					digest := sha256.Sum256(frame)
					expectedID := hex.EncodeToString(digest[:])
					topic, kind, subject := "identifier.verified.v1", "identifier", identifierID
					if index == 1 {
						topic, kind, subject = "user.created.v1", "user", string(record.UserID)
					}
					if event.index != index || event.id != expectedID || payload.ID != expectedID || event.topic != topic || payload.EventType != topic || payload.EventIndex != uint16(index) ||
						payload.CommandID != string(result.Issuance.CommandID) || payload.TenantID != "AAAAAAAAAAAAAAAAAAAAAQ" || payload.UserID != string(record.UserID) || payload.OperationID != "identity.phone.verify" ||
						payload.SubjectType != kind || payload.SubjectID != subject || payload.BeforeVersion != "0" || payload.AfterVersion != "1" || len(event.digest) != 64 {
						t.Fatal("signup lifecycle lost actual creation, verified identifier or deterministic index", index)
					}
				}
				readSessionEffects := func() [3]string {
					t.Helper()
					var snapshot [3]string
					if err := db.QueryRow(ctx, `SELECT row_to_json(i)::text,row_to_json(s)::text,row_to_json(f)::text
FROM session_store.session_issuances i JOIN session_store.sessions s ON s.tenant_id=i.tenant_id AND s.session_id=i.session_id
JOIN session_store.families f ON f.tenant_id=i.tenant_id AND f.family_id=i.family_id
WHERE i.tenant_id='AAAAAAAAAAAAAAAAAAAAAQ' AND i.command_id=$1 AND i.purpose='identity.phone.verify' AND i.user_id=$2 AND i.session_id=$3 AND i.family_id=$4`,
						verifyCommand, string(record.UserID), record.SessionID, record.FamilyID).Scan(&snapshot[0], &snapshot[1], &snapshot[2]); err != nil {
						t.Fatal("actual retained signup/session effect missing", err)
					}
					return snapshot
				}
				sessionEffects := readSessionEffects()
				wire, err := result.Issuance.Token.Reveal()
				if err != nil || wire == cookie.Token() {
					t.Fatal("fresh committed bearer unavailable", err)
				}
				if _, err := result.CSRFToken.Reveal(); err != nil {
					t.Fatal("fresh committed CSRF unavailable", err)
				}
				token, _ := session.ParseToken(wire)
				credential, _ := session.NewCredential(session.CredentialBearer, token)
				reader, err := sessionpg.NewOTPSessionService(pool, sessionpg.OTPSessionServiceConfig{Repository: c.Session, Profile: c.Profile,
					Validation: session.ServiceConfig{Profile: session.StorageStatefulOpaque, Audience: c.Profile.Audience, Clock: clock.System{}, MaximumDuration: time.Second, ClockUncertainty: time.Millisecond, LookupKeys: []session.DigestKey{key}}})
				if err != nil {
					t.Fatal(err)
				}
				accepted, err := reader.Get(ctx, session.GetRequest{TenantID: "AAAAAAAAAAAAAAAAAAAAAQ", Credential: credential})
				if err != nil || !accepted.Authenticated {
					t.Fatal("normal session reader rejected signup bearer", err)
				}
				restarted, err := NewPhoneSignupVerifyService(sender, c)
				if err != nil {
					t.Fatal(err)
				}
				history, err := restarted.RecoverVerify(ctx, otp.SigninRecoveryRequest{TenantID: request.TenantID, Caller: caller, Flow: flow, Recovery: result.Recovery})
				if err != nil || history.Issuance.CommitOutcome != identity.CommitOutcomeCommitted || !history.Issuance.Replayed || history.Issuance.CommandID != result.Issuance.CommandID {
					t.Fatal("code-free restart recovery lost the original signup commit", err)
				}
				if history.SessionID != record.SessionID {
					t.Fatal("code-free restart recovery lost the original session identity")
				}
				if _, err := history.Issuance.Token.Reveal(); err == nil {
					t.Fatal("signup recovery redelivered bearer")
				}
				if _, err := history.CSRFToken.Reveal(); err == nil {
					t.Fatal("signup recovery redelivered CSRF")
				}
				// A terminal committed journal short-circuits participant recovery;
				// this proves real retained effects survive metadata-only restart
				// recovery, not a direct PhoneSignupEffect.Recover invocation.
				if after := readSessionEffects(); after != sessionEffects {
					t.Fatal("restart recovery changed native session or retained issuance")
				}
				if after := readEvents(); !reflect.DeepEqual(after, events) {
					t.Fatal("restart recovery duplicated or changed signup lifecycle")
				}
				again, err := service.Verify(ctx, request)
				if err == nil || again.SessionID != "" {
					t.Fatal("consumed original created another account/session")
				}
				if after := readEvents(); !reflect.DeepEqual(after, events) {
					t.Fatal("consumed original changed lifecycle effects")
				}
			}
			attemptedID := result.Issuance.CommandID
			if recovery, err := result.Recovery.Bindings(); err == nil {
				attemptedID = recovery.Attempt.CommandID
			}
			attemptedCommand, _ := base64.RawURLEncoding.Strict().DecodeString(string(attemptedID))
			var users, phones, credentials, sessions, finalized, consumed, liveSessions, families, lifecycle, bindings int
			if err := db.QueryRow(ctx, `SELECT (SELECT count(*) FROM identity.users),(SELECT count(*) FROM identity.identifiers WHERE kind='phone' AND verified),
(SELECT count(*) FROM identity.credential_references),(SELECT count(*) FROM session_store.session_issuances),(SELECT count(*) FROM otp_store.challenges WHERE state='finalized'),
(SELECT count(*) FROM session_store.preauth_transactions WHERE state='consumed'),(SELECT count(*) FROM session_store.sessions),(SELECT count(*) FROM session_store.families),
(SELECT count(*) FROM public.outbox_messages WHERE metadata->>'identity.tenant_id'='AAAAAAAAAAAAAAAAAAAAAQ' AND metadata->>'identity.command_id'=$2),
(SELECT count(*) FROM public.identity_outbox_bindings WHERE tenant_id='AAAAAAAAAAAAAAAAAAAAAQ' AND command_id=$1)`, attemptedCommand, string(attemptedID)).Scan(&users, &phones, &credentials, &sessions, &finalized, &consumed, &liveSessions, &families, &lifecycle, &bindings); err != nil {
				t.Fatal(err)
			}
			want, occupants := 0, 0
			if success {
				want = 1
			}
			if mode == "occupied-after-send" {
				occupants = 1
			}
			if users != want+occupants || phones != want+occupants || credentials != 0 || sessions != want || liveSessions != want || families != want || finalized != want || consumed != want || lifecycle != 2*want || bindings != 2*want {
				t.Fatal("account, phone, consuming OTP/pre-auth, session and both lifecycle events were not atomic", users, phones, credentials, sessions, finalized, consumed, liveSessions, families, lifecycle, bindings)
			}
			if mode == "creation-event-write-failure" || mode == "session-write-failure" {
				var observed bool
				if err := db.QueryRow(ctx, `SELECT is_called FROM public.signup_late_failure_observed`).Scan(&observed); err != nil || !observed {
					t.Fatal("rollback did not reach its declared provisional persistence boundary", err)
				}
			}
		})
	}
}
