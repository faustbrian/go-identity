//go:build integration

package postgres

import (
	"context"
	"encoding/base64"
	"os"
	"testing"
	"time"

	bearerauth "github.com/faustbrian/go-authentication/v2"
	auth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/otp"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	"github.com/jackc/pgx/v5"
)

func TestPublicEmailOTPSessionRotationPostgres(t *testing.T) {
	if os.Getenv("IDENTITY_TEST_OTP_ROTATION") != "1" {
		t.Skip("set IDENTITY_TEST_OTP_ROTATION=1 for the real one-minute rotation journey")
	}
	testPublicSendPostgresScenario(t, false, false, &publicSigninScenario{rotation: true})
}

// A second verified address permits the other remember choice without bypassing
// the recipient's resend floor. Both actual Send/Signin sessions share one real
// refresh-age wait, without rewriting stored clocks or authentication evidence.
func secondOTPRotationSource(t *testing.T, ctx context.Context, db *pgx.Conn, sender *SendService, send SendConfig, c SigninConfig, original otp.SendRequest, first otp.SigninResult) otp.SigninResult {
	t.Helper()
	s, _ := first.Issuance.Session.Bindings()
	remember, _ := s.Remember.Bindings()
	remember.Choice = session.PersistentSession
	persistent, err := session.NewRememberPolicy(remember)
	if err != nil {
		t.Fatal(err)
	}
	r := original
	r.Caller = original.Caller.Clone()
	r.IdempotencyKey, _ = identity.NewIdempotencyKey([]byte("actual-public-signin-rotation-persistent"))
	r.Destination, err = otp.NewDestinationInput("rotation-persistent@example.test")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = db.Exec(ctx, `INSERT INTO identity.identifiers(tenant_id,user_id,identifier_id,kind,canonical_value,verified,is_primary,version,verification_state,verification_version,verified_at) VALUES($1,$2,'rotation-email','email',$3,true,false,9,2,3,clock_timestamp())`, string(s.TenantID), string(s.UserID), r.Destination.Value()); err != nil {
		t.Fatal("second verified recipient fixture", err)
	}
	flowID, _ := identity.NewPreAuthTransactionID()
	flowToken, err := session.NewToken(32)
	if err != nil {
		t.Fatal(err)
	}
	flowWire, err := flowToken.Reveal()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	b := session.PreAuthBinding{ID: flowID, Intent: session.PreAuthIntent{TenantID: s.TenantID, Action: send.PreAuthAction, Origin: "https://identity.example.invalid", Nonce: [32]byte{2}, Remember: persistent, PolicyID: send.PolicyID, PolicyVersion: send.PolicyVersion}, IssuedAt: now, ExpiresAt: now.Add(5 * time.Minute)}
	key, err := session.NewDigestKey(3, send.Store.PreAuthCookieKeys[3])
	if err != nil {
		t.Fatal(err)
	}
	digest, err := flowToken.PreAuthDigest(key, b)
	if err != nil {
		t.Fatal(err)
	}
	flow, err := session.NewPreAuthTransaction(session.PreAuthTransactionSpec{Binding: b, Cookie: digest, Version: 1})
	if err != nil {
		t.Fatal(err)
	}
	profile, err := newPreAuthProfile(send.Store.PreAuth, send.Store.PreAuthCookieKeys)
	if err != nil {
		t.Fatal(err)
	}
	admissionInsert(t, ctx, db, profile, flow)
	r.Flow, err = otp.NewPreAuthSendFlow(flowID, bearerauth.NewBearerCredential(flowWire))
	if err != nil {
		t.Fatal(err)
	}
	sent, err := sender.Send(ctx, r)
	if err != nil || sent.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("persistent source actual Send", err)
	}
	id, _ := base64.RawURLEncoding.Strict().DecodeString(string(sent.CommandID))
	message := persistedSendMessage(t, ctx, db, id)
	code, err := auth.NewOneTimeCode(message.Body)
	if err != nil {
		t.Fatal(err)
	}
	service, err := NewSigninService(sender, c)
	if err != nil {
		t.Fatal(err)
	}
	result, err := service.Signin(ctx, otp.SigninRequest{TenantID: r.TenantID, UserID: r.UserID, Caller: r.Caller, Flow: r.Flow, SendCommandID: sent.CommandID, Code: code})
	if err != nil || result.Issuance.CommitOutcome != identity.CommitOutcomeCommitted || result.Issuance.Replayed || result.SessionID == "" {
		t.Fatal("persistent source is not genuinely consumed email OTP", err)
	}
	return result
}

func exerciseOTPSessionRotationPostgres(t *testing.T, ctx context.Context, db *pgx.Conn, sender *SendService, send SendConfig, c SigninConfig, original otp.SendRequest, first otp.SigninResult, lookup session.DigestKey, csrf session.CSRFKey, cookie session.CookiePolicy) {
	t.Helper()
	second := secondOTPRotationSource(t, ctx, db, sender, send, c, original, first)
	history, err := (sessionpg.RotationMigrationSource{Schema: c.Session.Schema, Version: 208}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, migration := range history {
		if _, err = db.Exec(ctx, migration.UpSQL()); err != nil {
			t.Fatal("rotation history", err)
		}
	}
	validation := session.ServiceConfig{Profile: session.StorageStatefulOpaque, Audience: c.Profile.Audience, Clock: clock.System{}, MaximumDuration: time.Second, ClockUncertainty: time.Millisecond, LookupKeys: []session.DigestKey{lookup}}
	reader, err := sessionpg.NewOTPSessionService(sender.pool, sessionpg.OTPSessionServiceConfig{Repository: c.Session, Profile: c.Profile, Validation: validation})
	if err != nil {
		t.Fatal(err)
	}
	execution := sessionpg.IssueExecutorConfig{Repository: c.Session, Profile: sessionpg.IssueAdmissionConfig{GlobalAuthorityID: c.Profile.GlobalAuthorityID, PolicyNamespace: c.Profile.PolicyNamespace, Audience: c.Profile.Audience, AuthenticationMethod: "password", CredentialKind: identity.CredentialPassword, CredentialOwner: "identity/password"}, Coordinator: c.Coordinator, Authorization: publicSendPolicy{}, Clock: clock.System{}, PolicyID: send.PolicyID, PolicyVersion: 9, AuditRetentionVersion: 1}
	executor, err := sessionpg.NewOTPRotationExecutor(sender.pool, sessionpg.RotationExecutorConfig{Execution: execution, Sessions: reader}, c.Profile)
	if err != nil {
		t.Fatal("native OTP rotation composition", err)
	}
	rotationConfig := session.RotationConfig{PolicyID: execution.PolicyID, PolicyVersion: execution.PolicyVersion, MaximumDuration: 2 * time.Second, LookupKey: lookup, TokenSize: 32, Cookie: cookie}
	rotator, err := session.NewSessionRotatorWithCSRF(reader, executor, rotationConfig, csrf)
	if err != nil {
		t.Fatal(err)
	}
	type issuedSource struct {
		request session.GetRequest
		record  session.Session
		csrf    session.CSRFToken
	}
	sources := make([]issuedSource, 0, 2)
	for index, issued := range []otp.SigninResult{first, second} {
		spec, err := issued.Issuance.Session.Bindings()
		if err != nil || spec.Remember.Choice() != []session.RememberChoice{session.BrowserSession, session.PersistentSession}[index] {
			t.Fatal("source changed resolved remember policy", err)
		}
		proof, err := issued.Issuance.Session.OTPAuthentication().Bindings()
		if err != nil || proof.IdentifierKind != identity.IdentifierEmail {
			t.Fatal("source is not original email OTP", err)
		}
		var finalized int
		if err := db.QueryRow(ctx, `SELECT count(*) FROM otp_store.challenges WHERE tenant_id=$1 AND challenge_id=$2 AND state='finalized'`, string(spec.TenantID), proof.ChallengeID).Scan(&finalized); err != nil || finalized != 1 {
			t.Fatal("source OTP was not actually finalized", err)
		}
		wire, err := issued.Issuance.Token.Reveal()
		if err != nil {
			t.Fatal(err)
		}
		token, err := session.ParseToken(wire)
		if err != nil {
			t.Fatal(err)
		}
		credential, err := session.NewCredential(session.CredentialCookie, token)
		if err != nil {
			t.Fatal(err)
		}
		input := session.GetRequest{TenantID: spec.TenantID, Credential: credential}
		live, err := reader.Get(ctx, input)
		if err != nil || !live.Authenticated || live.NeedsRefresh {
			t.Fatal("genuine new OTP session has incorrect refresh admission", err)
		}
		if deferred, err := rotator.Prepare(live, proof.CommandID, "otp-rotation-deferred"); err != session.ErrRotationDeferred || deferred != (session.PreparedRotation{}) {
			t.Fatal("new session bypassed original refresh floor", err)
		}
		sources = append(sources, issuedSource{input, issued.Issuance.Session, issued.CSRFToken})
	}
	last, _ := sources[1].record.Bindings()
	policy, _ := last.Remember.Bindings()
	wait := time.NewTimer(time.Until(last.LastActivityAt.Add(policy.RefreshAfter + 10*time.Millisecond)))
	defer wait.Stop()
	select {
	case <-ctx.Done():
		t.Fatal("real refresh threshold", ctx.Err())
	case <-wait.C:
	}
	prepare := func(t *testing.T, owner *session.SessionRotator, input session.GetRequest) session.PreparedRotation {
		t.Helper()
		live, err := reader.Get(ctx, input)
		if err != nil || !live.Authenticated || !live.NeedsRefresh {
			t.Fatal("genuine source did not become refresh-due", err)
		}
		id, _ := identity.NewCommandID()
		prepared, err := owner.Prepare(live, id, "otp-rotation")
		if err != nil {
			t.Fatal("OTP successor preparation", err)
		}
		return prepared
	}
	assertNoEffects := func(t *testing.T, prepared session.PreparedRotation) {
		t.Helper()
		request, _ := prepared.Request()
		command, _ := request.Command()
		rotation, _ := command.Rotation()
		id, _ := base64.RawURLEncoding.Strict().DecodeString(string(rotation.Binding.CommandID))
		var effects int
		if err := db.QueryRow(ctx, `SELECT (SELECT count(*) FROM session_store.session_rotations WHERE command_id=$1)+(SELECT count(*) FROM session_store.retired_tokens WHERE command_id=$1)+(SELECT count(*) FROM public.identity_outbox_bindings WHERE command_id=$1)`, id).Scan(&effects); err != nil || effects != 0 {
			t.Fatal("denied OTP rotation retained effects", err)
		}
		if _, err := prepared.CSRFToken(); err == nil {
			t.Fatal("denied OTP rotation exposed successor CSRF")
		}
	}
	assertOriginal := func(t *testing.T, prepared session.PreparedRotation) {
		t.Helper()
		request, _ := prepared.Request()
		command, _ := request.Command()
		rotation, _ := command.Rotation()
		repository, err := sessionpg.NewRepository(sender.pool, c.Session)
		if err != nil {
			t.Fatal(err)
		}
		stored, err := repository.Get(ctx, rotation.Binding.TenantID, rotation.Binding.RecordID)
		actual, actualErr := stored.Session.Bindings()
		expected, _ := rotation.Source.Bindings()
		actualAuthority, _ := actual.Authority.Bindings()
		expectedAuthority, _ := expected.Authority.Bindings()
		actualProof, _ := stored.Session.OTPAuthentication().Bindings()
		expectedProof, _ := rotation.Source.OTPAuthentication().Bindings()
		if err != nil || actualErr != nil || stored.Revoked || stored.FamilyRevoked || actual.Version != expected.Version || actual.Lookup != expected.Lookup || !actual.LastActivityAt.Equal(expected.LastActivityAt) || actualAuthority != expectedAuthority || actualProof != expectedProof {
			t.Fatal("denied rotation changed original session", err, actualErr)
		}
	}
	for _, mutation := range []struct{ name, change, restore string }{
		{"stale-identifier", `UPDATE identity.identifiers SET verification_version=verification_version+1 WHERE tenant_id=$1 AND identifier_id='email'`, `UPDATE identity.identifiers SET verification_version=verification_version-1 WHERE tenant_id=$1 AND identifier_id='email'`},
		{"withdrawn-identifier", `UPDATE identity.identifiers SET verified=false,is_primary=false,verification_state=1,verified_at=NULL WHERE tenant_id=$1 AND identifier_id='email'`, `UPDATE identity.identifiers SET verified=true,is_primary=true,verification_state=2,verified_at=clock_timestamp() WHERE tenant_id=$1 AND identifier_id='email'`},
		{"stale-security-epoch", `UPDATE identity.users SET credential_version=credential_version+1 WHERE tenant_id=$1`, `UPDATE identity.users SET credential_version=credential_version-1 WHERE tenant_id=$1`},
		{"stale-authorization", `UPDATE authorization_subject_authorities SET version=version+1 WHERE tenant_id=$1`, `UPDATE authorization_subject_authorities SET version=version-1 WHERE tenant_id=$1`},
	} {
		t.Run(mutation.name, func(t *testing.T) {
			prepared := prepare(t, rotator, sources[0].request)
			if _, err := db.Exec(ctx, mutation.change, string(original.TenantID)); err != nil {
				t.Fatal(err)
			}
			defer func() {
				if _, err := db.Exec(ctx, mutation.restore, string(original.TenantID)); err != nil {
					t.Error("authority fixture cleanup", err)
				}
			}()
			if result, err := rotator.Rotate(ctx, prepared); err == nil || result.CommitOutcome == identity.CommitOutcomeCommitted || result.Token != (session.Token{}) {
				t.Fatal("changed current authority admitted OTP rotation", err)
			}
			if live, err := reader.Get(ctx, sources[0].request); err == nil && live.Authenticated {
				t.Fatal("reader admitted changed current authority")
			}
			assertNoEffects(t, prepared)
			assertOriginal(t, prepared)
		})
	}
	t.Run("current-policy-denial", func(t *testing.T) {
		deniedConfig := execution
		deniedConfig.Authorization = otpRotationDenyPolicy{}
		deniedExecutor, err := sessionpg.NewOTPRotationExecutor(sender.pool, sessionpg.RotationExecutorConfig{Execution: deniedConfig, Sessions: reader}, c.Profile)
		if err != nil {
			t.Fatal(err)
		}
		deniedRotator, err := session.NewSessionRotatorWithCSRF(reader, deniedExecutor, rotationConfig, csrf)
		if err != nil {
			t.Fatal(err)
		}
		prepared := prepare(t, deniedRotator, sources[0].request)
		if result, err := deniedRotator.Rotate(ctx, prepared); err == nil || result.CommitOutcome == identity.CommitOutcomeCommitted || result.Token != (session.Token{}) {
			t.Fatal("current policy denied but successor escaped", err)
		}
		assertNoEffects(t, prepared)
		assertOriginal(t, prepared)
	})
	t.Run("late-audit-rollback", func(t *testing.T) {
		prepared := prepare(t, rotator, sources[0].request)
		if _, err := db.Exec(ctx, `ALTER TABLE audit.records ADD CONSTRAINT otp_rotation_reject CHECK(action<>'identity.session.refresh' OR outcome<>1) NOT VALID`); err != nil {
			t.Fatal(err)
		}
		result, failure := rotator.Rotate(ctx, prepared)
		if _, err := db.Exec(ctx, `ALTER TABLE audit.records DROP CONSTRAINT otp_rotation_reject`); err != nil {
			t.Fatal("audit fixture cleanup", err)
		}
		if failure == nil || result.CommitOutcome == identity.CommitOutcomeCommitted || result.Token != (session.Token{}) {
			t.Fatal("failed mandatory audit admitted OTP rotation", failure)
		}
		assertNoEffects(t, prepared)
		assertOriginal(t, prepared)
		if live, err := reader.Get(ctx, sources[0].request); err != nil || !live.Authenticated {
			t.Fatal("audit rollback retired original OTP credential", err)
		}
	})
	for _, source := range sources {
		prepared := prepare(t, rotator, source.request)
		competing := prepare(t, rotator, source.request)
		request, _ := prepared.Request()
		result, err := rotator.Rotate(ctx, prepared)
		if err != nil || result.CommitOutcome != identity.CommitOutcomeCommitted || result.Replayed || result.Token == (session.Token{}) || result.Cookie.Name != "__Host-session" || result.Cookie.Value != "" {
			t.Fatal("native OTP rotation did not deliver original successor", err)
		}
		before, _ := source.record.Bindings()
		after, _ := result.Session.Bindings()
		beforeProof, _ := source.record.OTPAuthentication().Bindings()
		afterProof, _ := result.Session.OTPAuthentication().Bindings()
		beforeLife, _ := source.record.Lifetime(time.Now())
		afterLife, _ := result.Session.Lifetime(time.Now())
		if beforeProof != afterProof || before.Authentication != after.Authentication || before.Remember != after.Remember || !before.IssuedAt.Equal(after.IssuedAt) || !beforeLife.AbsoluteExpiresAt.Equal(afterLife.AbsoluteExpiresAt) || after.Version != before.Version+1 || after.FamilyID != before.FamilyID || after.FamilyVersion != before.FamilyVersion || after.TenantID != before.TenantID || after.UserID != before.UserID {
			t.Fatal("rotation changed original OTP provenance, lifetime, remember or scope")
		}
		beforeAuthority, _ := before.Authority.Bindings()
		afterAuthority, _ := after.Authority.Bindings()
		beforeAuthority.Session.Version++
		if beforeAuthority != afterAuthority {
			t.Fatal("rotation changed original complete authority vector")
		}
		if (before.Remember.Choice() == session.BrowserSession) != (result.Cookie.MaxAge == 0 && result.Cookie.Expires.IsZero()) {
			t.Fatal("rotation changed browser persistence")
		}
		csrfToken, err := prepared.CSRFToken()
		if err != nil || result.Session.CSRFState().Check(session.CSRFBinding{TenantID: after.TenantID, SessionID: after.SessionID, SessionVersion: after.Version}, csrfToken, csrf) != nil || result.Session.CSRFState().Check(session.CSRFBinding{TenantID: after.TenantID, SessionID: after.SessionID, SessionVersion: after.Version}, source.csrf, csrf) == nil {
			t.Fatal("successor lost fresh exact-version CSRF", err)
		}
		if _, err := csrfToken.Reveal(); err != nil {
			t.Fatal("original successor CSRF custody unavailable", err)
		}
		if _, err := csrfToken.Reveal(); err == nil {
			t.Fatal("successor CSRF custody delivered twice")
		}
		if old, err := reader.Get(ctx, source.request); err != nil || old.Authenticated {
			t.Fatal("retired original OTP credential still authenticates", err)
		}
		wire, err := result.Token.Reveal()
		if err != nil {
			t.Fatal("original successor bearer custody unavailable", err)
		}
		if _, err := result.Token.Reveal(); err == nil {
			t.Fatal("successor bearer custody delivered twice")
		}
		parsed, err := session.ParseToken(wire)
		if err != nil {
			t.Fatal(err)
		}
		credential, _ := session.NewCredential(session.CredentialCookie, parsed)
		if current, err := reader.Get(ctx, session.GetRequest{TenantID: after.TenantID, Credential: credential}); err != nil || !current.Authenticated {
			t.Fatal("original successor does not authenticate", err)
		}
		if denied, err := rotator.Rotate(ctx, competing); err == nil || denied.CommitOutcome == identity.CommitOutcomeCommitted || denied.Token != (session.Token{}) {
			t.Fatal("same-source CAS created a second OTP successor", err)
		}
		assertNoEffects(t, competing)
		if repeated, err := executor.ExecuteRotation(ctx, request); err != nil || repeated.Receipt.Outcome != identity.CommitOutcomeCommitted || !repeated.Replayed {
			t.Fatal("exact native replay lost original receipt", err)
		}
		if repeated, err := rotator.Rotate(ctx, prepared); err == nil || repeated.Token != (session.Token{}) || repeated.Cookie.Name != "" {
			t.Fatal("same preparation redelivered transport custody", err)
		}
		if recovered, err := rotator.Recover(ctx, request); err != nil || recovered.CommitOutcome != identity.CommitOutcomeCommitted || !recovered.Replayed || recovered.Token != (session.Token{}) || recovered.Cookie.Name != "" || recovered.Cookie.Value != "" {
			t.Fatal("historical recovery regenerated transport custody", err)
		}
		freshReader, err := sessionpg.NewOTPSessionService(sender.pool, sessionpg.OTPSessionServiceConfig{Repository: c.Session, Profile: c.Profile, Validation: validation})
		if err != nil {
			t.Fatal(err)
		}
		fresh, err := sessionpg.NewOTPRotationExecutor(sender.pool, sessionpg.RotationExecutorConfig{Execution: execution, Sessions: freshReader}, c.Profile)
		if err != nil {
			t.Fatal(err)
		}
		command, _ := request.Command()
		rotation, _ := command.Rotation()
		b := rotation.Binding
		query := identity.RecoveryQuery{CommandID: b.CommandID, TenantID: b.TenantID, UserID: b.UserID, ActorID: b.ActorID, ActorKind: b.ActorKind, OperationID: b.OperationID, RecordID: b.RecordID, LinkMode: b.LinkMode}
		caller := authorization.DecisionContext{PolicyRevision: authorization.Revision(execution.PolicyVersion), CorrelationID: b.CorrelationID, Request: authorization.Request{Subject: authorization.Subject{Kind: b.ActorKind, ID: authorization.SubjectID(b.ActorID)}, Action: authorization.Action(b.OperationID), Tenant: authorization.TenantID(b.TenantID), Resource: authorization.Resource{Type: "identity.user", ID: authorization.ResourceID(b.UserID)}}}
		if recovered, err := fresh.RecoverRotationCommand(ctx, query, caller); err != nil || recovered.Outcome != identity.CommitOutcomeCommitted || recovered.Binding != b {
			t.Fatal("code-free restart recovery lost original receipt", err)
		}
		id, _ := base64.RawURLEncoding.Strict().DecodeString(string(result.CommandID))
		var rotations, retired, audits, events int
		if err := db.QueryRow(ctx, `SELECT (SELECT count(*) FROM session_store.session_rotations WHERE command_id=$1),(SELECT count(*) FROM session_store.retired_tokens WHERE command_id=$1),(SELECT count(*) FROM audit.identity_command_bindings WHERE command_id=$1),(SELECT count(*) FROM public.identity_outbox_bindings WHERE command_id=$1)`, id).Scan(&rotations, &retired, &audits, &events); err != nil || rotations != 1 || retired != 1 || audits != 1 || events != 1 {
			t.Fatal("OTP rotation effects were not exact and atomic", err)
		}
	}
}

type otpRotationDenyPolicy struct{}

func (otpRotationDenyPolicy) Decide(_ context.Context, c authorization.DecisionContext) (authorization.Decision, error) {
	return authorization.Decision{Outcome: authorization.Deny, Revision: c.PolicyRevision}, nil
}
