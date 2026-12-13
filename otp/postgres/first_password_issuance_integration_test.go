//go:build integration

package postgres

import (
	"bytes"
	"context"
	"encoding/base64"
	"reflect"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v2"
	authcode "github.com/faustbrian/go-authentication/v3"
	authorization "github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/otp"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
	"github.com/jackc/pgx/v5"
)

// Every case enters through real canonical Email Send, real delivered code and
// native Signin. The source session has already passed the actual opaque OTP
// reader. No test-issued session, password credential or caller Allow is used.
func TestFirstPasswordIssuerPostgresNativeEmailSource(t *testing.T) {
	for _, variant := range []string{"issue-replay", "session-revoked", "family-revoked", "identifier-withdrawn", "identifier-epoch", "policy-epoch", "late-lifecycle-expiry"} {
		t.Run(variant, func(t *testing.T) {
			testPublicSendPostgresScenario(t, false, false, &publicSigninScenario{firstPassword: variant})
		})
	}
}

type nativeFirstPasswordActionPolicy struct {
	tenant   identity.TenantID
	user     identity.UserID
	target   string
	revision authorization.Revision
	calls    int
}

func (p *nativeFirstPasswordActionPolicy) Decide(_ context.Context, dc authorization.DecisionContext) (authorization.Decision, error) {
	p.calls++
	want := authorization.Attributes{"identity.otp.first-password.target": authorization.StringValue(p.target)}
	matched := dc.Request.Tenant == authorization.TenantID(p.tenant) && dc.Request.Subject.Kind == authorization.SubjectUser && dc.Request.Subject.ID == authorization.SubjectID(p.user) && dc.Request.Action == "identity.password.set" && dc.Request.Resource.Type == "identity.user" && dc.Request.Resource.ID == authorization.ResourceID(p.user) && dc.PolicyRevision == p.revision && !dc.Request.Environment.Time.IsZero() && len(dc.Request.Resource.Attributes) == 1
	for k, v := range want {
		matched = matched && dc.Request.Resource.Attributes[k].Equal(v)
	}
	if !matched {
		return authorization.Decision{Outcome: authorization.Deny, Revision: p.revision}, nil
	}
	return authorization.Decision{Outcome: authorization.Allow, Revision: p.revision}, nil
}

func exerciseFirstPasswordIssuerPostgres(t *testing.T, ctx context.Context, db *pgx.Conn, prior *SendService, config SendConfig, signin SigninConfig, request otp.SendRequest, result otp.SigninResult, bearer string, variant string) {
	t.Helper()
	s, _ := result.Issuance.Session.Bindings()
	config.Session = nil
	config.Store.PreAuth, config.Store.PreAuthCookieKeys = sessionpg.Config{}, nil
	profile, originalChecks, err := config.Policy.Bindings()
	if err != nil {
		t.Fatal("original native policy fixture", err)
	}
	profile.Purpose = otp.PurposeStepUp
	codeProfile, err := otp.NewCodeProfile(profile)
	if err != nil {
		t.Fatal(err)
	}
	config.Policy, err = otp.NewAttemptPolicy(codeProfile, otp.CheckPolicySpec{LockoutAfter: originalChecks.LockoutAfter})
	if err != nil {
		t.Fatal(err)
	}
	action := &nativeFirstPasswordActionPolicy{tenant: s.TenantID, user: s.UserID, target: string(s.UserID), revision: authorization.Revision(config.PolicyVersion)}
	selected := FirstPasswordIssuerConfig{Send: config, Source: FirstPasswordSessionConfig{Store: signin.Session, Profile: signin.Profile, RetainedTokenKeys: map[uint32][]byte{11: bytes.Repeat([]byte{0x79}, 32)}, FreshnessLimit: 15 * time.Minute}, ActionPolicy: kernel.CommandQueryPolicy{Clock: clock.System{}, Authorization: action, PolicyVersion: config.PolicyVersion}}
	if variant == "late-lifecycle-expiry" {
		provenance, err := result.Issuance.Session.OTPAuthentication().Bindings()
		if err != nil {
			t.Fatal(err)
		}
		// Freeze one short operation-policy ceiling from the genuine source's
		// original authentication time. It is never changed after invocation.
		selected.Source.FreshnessLimit = time.Now().UTC().Add(1500 * time.Millisecond).Sub(provenance.AuthenticatedAt)
	}
	keys, err := keyring.New(map[string][]byte{"issue-envelope": bytes.Repeat([]byte{0x71}, 32)})
	if err != nil {
		t.Fatal(err)
	}
	crypto, err := envelope.NewService(keys)
	if err != nil {
		t.Fatal(err)
	}
	issuer, err := NewFirstPasswordIssuer(prior.pool, selected, crypto)
	if err != nil {
		t.Fatal("selected native first-password composition", err)
	}
	if err := issuer.Initialize(ctx); err != nil {
		t.Fatal(err)
	}
	flow, err := otp.NewSessionSendFlow(s.SessionID, auth.NewBearerCredential(bearer))
	if err != nil {
		t.Fatal(err)
	}
	request.Flow, request.UserID, request.Purpose, request.Channel, request.TargetID = flow, s.UserID, otp.PurposeStepUp, otp.ChannelEmail, action.target
	request.Caller = request.Caller.Clone()
	request.Caller.Request.Subject = authorization.Subject{Kind: authorization.SubjectUser, ID: authorization.SubjectID(s.UserID)}
	request.IdempotencyKey, err = identity.NewIdempotencyKey([]byte("first-password-native-issuer"))
	if err != nil {
		t.Fatal(err)
	}
	if variant == "late-lifecycle-expiry" {
		proveFirstPasswordLateLifecycleExpiry(t, ctx, db, issuer, request, result.Issuance.Session)
		return
	}
	if variant != "issue-replay" {
		proveFirstPasswordLockedSourceDenial(t, ctx, db, issuer, request, variant)
		return
	}
	sent, err := issuer.Send(ctx, request)
	if err != nil || sent.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("genuine source did not issue first-password Email step-up", err, sent.Outcome)
	}
	if action.calls != 1 {
		t.Fatal("independent action authorization missing")
	}
	raw, _ := base64.RawURLEncoding.DecodeString(string(sent.CommandID))
	message := persistedSendMessage(t, ctx, db, raw)
	if _, err := authcode.NewOneTimeCode(message.Body); err != nil {
		t.Fatal("native delivery did not contain the generated code", err)
	}
	var challenges, deliveries int
	if err := db.QueryRow(ctx, `SELECT (SELECT count(*) FROM otp_store.challenges WHERE issue_command_id=$1),(SELECT count(*) FROM identity.delivery_intents WHERE command_id=$1)`, raw).Scan(&challenges, &deliveries); err != nil || challenges != 1 || deliveries != 1 {
		t.Fatal("first-password issuance/delivery not atomic and singular", err, challenges, deliveries)
	}
	restarted, err := NewFirstPasswordIssuer(prior.pool, selected, crypto)
	if err != nil {
		t.Fatal(err)
	}
	again, err := restarted.Send(ctx, request)
	if err != nil || again.CommandID != sent.CommandID || again.Outcome != identity.CommitOutcomeCommitted || action.calls != 2 {
		t.Fatal("native replay renewed source or skipped fresh action decision", err)
	}
	if after := persistedSendMessage(t, ctx, db, raw); after.Body != message.Body {
		t.Fatal("replay regenerated delivered code")
	}
	proveFirstPasswordEncryptedRestoration(t, ctx, issuer, request, sent.CommandID, message.Body)
}

func proveFirstPasswordLateLifecycleExpiry(t *testing.T, ctx context.Context, db *pgx.Conn, issuer *FirstPasswordIssuer, request otp.SendRequest, original session.Session) {
	t.Helper()
	// This actual lifecycle INSERT follows the native challenge, delivery and
	// required audit writes. Its same-transaction assertions make an earlier
	// preparation denial incapable of satisfying the regression.
	if _, err := db.Exec(ctx, `CREATE FUNCTION public.first_password_late_lifecycle() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF NEW.topic='otp.sent.v1' THEN
  IF NOT EXISTS(SELECT 1 FROM otp_store.challenges WHERE purpose='step-up')
     OR NOT EXISTS(SELECT 1 FROM identity.delivery_intents WHERE purpose='otp-step-up') THEN
   RAISE EXCEPTION 'first-password fixture did not reach staged effects';
  END IF;
  PERFORM pg_advisory_xact_lock(370031);
 END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER first_password_late_lifecycle BEFORE INSERT ON public.outbox_messages FOR EACH ROW EXECUTE FUNCTION public.first_password_late_lifecycle()`); err != nil {
		t.Fatal("late lifecycle fixture", err)
	}
	blocker, err := db.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		cleanup, stop := context.WithTimeout(context.Background(), time.Second)
		defer stop()
		_ = blocker.Rollback(cleanup)
	}()
	if _, err := blocker.Exec(ctx, `SELECT pg_advisory_xact_lock(370031)`); err != nil {
		t.Fatal(err)
	}
	provenance, _ := original.OTPAuthentication().Bindings()
	deadline := provenance.AuthenticatedAt.Add(issuer.sender.owner.store.firstPassword.freshness)
	runCtx, cancel := context.WithTimeout(ctx, issuer.sender.timeout)
	defer cancel()
	type response struct {
		result otp.SendResult
		err    error
	}
	done := make(chan response, 1)
	joined := false
	defer func() {
		cancel()
		cleanup, stop := context.WithTimeout(context.Background(), time.Second)
		defer stop()
		_ = blocker.Rollback(cleanup)
		if !joined {
			select {
			case <-done:
			case <-time.After(3 * time.Second):
				t.Error("first-password native worker did not stop")
			}
		}
	}()
	go func() { result, err := issuer.Send(runCtx, request); done <- response{result, err} }()
	tick := time.NewTicker(5 * time.Millisecond)
	defer tick.Stop()
	for {
		var waiting bool
		// This connection owns the long-lived blocking transaction. Activity
		// statistics can retain its first observation; the lock manager instead
		// proves a current waiter on this exact key, blocked by this backend.
		if err := db.QueryRow(ctx, `SELECT EXISTS(
 SELECT 1 FROM pg_locks
 WHERE locktype='advisory' AND database=(SELECT oid FROM pg_database WHERE datname=current_database())
   AND classid=0 AND objid=370031 AND objsubid=1 AND NOT granted
   AND pg_backend_pid()=ANY(pg_blocking_pids(pid)))`).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting {
			break
		}
		select {
		case early := <-done:
			joined = true
			t.Fatal("native issuer did not reach late lifecycle barrier", early.err, early.result.Outcome)
		case <-tick.C:
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
	for {
		var now time.Time
		if err := db.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
			t.Fatal(err)
		}
		if !now.Before(deadline) {
			break
		}
		select {
		case <-tick.C:
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
	if err := blocker.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	select {
	case outcome := <-done:
		joined = true
		if runCtx.Err() != nil {
			t.Fatal("late lifecycle fixture exceeded caller deadline", runCtx.Err())
		}
		if outcome.err == nil || outcome.result.Outcome == identity.CommitOutcomeCommitted {
			t.Fatal("late original deadline retained first-password issuance")
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	var challenges, deliveries, lifecycles int
	if err := db.QueryRow(ctx, `SELECT (SELECT count(*) FROM otp_store.challenges WHERE purpose='step-up'),(SELECT count(*) FROM identity.delivery_intents WHERE purpose='otp-step-up'),(SELECT count(*) FROM public.outbox_messages WHERE topic='otp.sent.v1')`).Scan(&challenges, &deliveries, &lifecycles); err != nil || challenges != 0 || deliveries != 0 || lifecycles != 1 {
		// The initial genuine Signin source's Send owns the one earlier
		// otp.sent lifecycle; the expired first-password command owns none.
		t.Fatal("late final check did not roll back challenge/delivery/lifecycle", err, challenges, deliveries, lifecycles)
	}
}

// Freeze genuine primary initiation, change one actual owner, then execute the
// real prepared command. Denial must occur before challenge/delivery creation,
// not merely in an outside-transaction projection comparison.
func proveFirstPasswordLockedSourceDenial(t *testing.T, ctx context.Context, db *pgx.Conn, issuer *FirstPasswordIssuer, r otp.SendRequest, variant string) {
	t.Helper()
	s := issuer.sender
	if err := s.owner.store.firstPassword.authorize(ctx, r); err != nil {
		t.Fatal(err)
	}
	kind, id, bearer, _ := r.Flow.Bindings()
	intent, err := s.owner.store.sendRequestIntent(sendInitiatingRequest{userID: r.UserID, flowKind: kind, flowID: id, purpose: r.Purpose, channel: r.Channel, destination: r.Destination, target: r.TargetID, network: r.Network, device: r.Device}, bearer)
	if err != nil {
		t.Fatal(err)
	}
	caller := r.Caller.Clone()
	caller.PolicyRevision = authorization.Revision(s.requestPolicyVersion)
	caller.Request.Action = "identity.otp.send"
	caller.Request.Resource = authorization.Resource{Type: "identity.request-admission", ID: "identity.otp.send"}
	scope := kernel.RequestKeyScope{TenantID: r.TenantID, ActorID: identity.ActorID(caller.Request.Subject.ID), ActorKind: caller.Request.Subject.Kind, Method: "POST", RouteID: "identity.otp.send"}
	feature := kernel.FeatureRegistration{Contributor: s.owner.Descriptor(), Operation: issuanceOperation(identity.FeatureSubjectUser)}
	binding, wire, err := s.coordinator.ResolvePreparedRequestKey(ctx, scope, r.IdempotencyKey, intent, caller, feature, s.owner)
	if err != nil {
		t.Fatal("actual original initiation", err)
	}
	defer clear(wire)
	input, err := s.owner.store.restoreSendInitiation(ctx, binding, wire, bearer)
	if err != nil {
		t.Fatal(err)
	}
	queries := map[string]string{
		"session-revoked":      `UPDATE session_store.sessions SET state='revoked' WHERE session_id=$1`,
		"family-revoked":       `UPDATE session_store.families SET state='revoked' WHERE family_id=(SELECT family_id FROM session_store.sessions WHERE session_id=$1)`,
		"identifier-withdrawn": `UPDATE identity.identifiers SET verified=false,is_primary=false,verification_state=3,verification_version=verification_version+1 WHERE user_id=(SELECT user_id FROM session_store.sessions WHERE session_id=$1) AND kind='email'`,
		"identifier-epoch":     `UPDATE identity.users SET identifier_version=identifier_version+1 WHERE user_id=(SELECT user_id FROM session_store.sessions WHERE session_id=$1)`,
		"policy-epoch":         `UPDATE authorization_subject_authorities SET version=version+1 WHERE subject_id=(SELECT user_id FROM session_store.sessions WHERE session_id=$1)`,
	}
	if _, err := db.Exec(ctx, queries[variant], id); err != nil {
		t.Fatal("mutate exact owned source", err)
	}
	command, err := s.owner.mapInitiatedSend(ctx, input)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := s.owner.store.preparedSendPlan(input.original, nil)
	if err != nil {
		t.Fatal(err)
	}
	outcome, err := s.coordinator.ExecutePreparedFeature(ctx, command, plan)
	if err == nil || outcome.Outcome == identity.CommitOutcomeCommitted {
		t.Fatal("changed native source admitted after preparation", variant)
	}
	var rows int
	raw, _ := base64.RawURLEncoding.DecodeString(string(binding.Admission.CommandID))
	if err := db.QueryRow(ctx, `SELECT (SELECT count(*) FROM otp_store.challenges WHERE issue_command_id=$1)+(SELECT count(*) FROM identity.delivery_intents WHERE command_id=$1)`, raw).Scan(&rows); err != nil || rows != 0 {
		t.Fatal("source denial wrote challenge or delivery", err, rows)
	}
}

func proveFirstPasswordEncryptedRestoration(t *testing.T, ctx context.Context, issuer *FirstPasswordIssuer, request otp.SendRequest, command identity.CommandID, deliveredCode string) {
	t.Helper()
	s := issuer.sender
	config := s.coordinatorConfig
	queryPolicy := s.requestKeys.Policy
	config.QueryPolicy = &queryPolicy
	source, err := NewCheckService(s, CheckConfig{Coordinator: config, CurrentAttemptKeyVersion: 7})
	if err != nil {
		t.Fatal(err)
	}
	b := identity.CommandBinding{TenantID: request.TenantID, UserID: request.UserID, ActorID: identity.ActorID(request.Caller.Request.Subject.ID), ActorKind: request.Caller.Request.Subject.Kind}
	q := checkQuery(b, command, "identity.otp.send", true)
	feature := kernel.FeatureRegistration{Contributor: s.owner.Descriptor(), Operation: issuanceOperation(identity.FeatureSubjectUser)}
	record, err := source.source.QueryPreparedFeature(ctx, q, source.planCaller(request.Caller, q), feature, s.owner)
	if err != nil {
		t.Fatal("real retained native preparation", err)
	}
	defer clear(record.InputCiphertext)
	defer clear(record.OutputCiphertext)
	_, _, bearer, _ := request.Flow.Bindings()
	input, err := s.owner.store.restoreSendInitiation(ctx, record.InputBinding, record.InputCiphertext, bearer)
	if err != nil {
		t.Fatal(err)
	}
	original, err := s.owner.mapInitiatedSend(ctx, input)
	if err != nil {
		t.Fatal(err)
	}
	generated, _, err := s.owner.RestoreFeaturePreparation(ctx, original, record.OutputGeneration, record.OutputCiphertext)
	if err != nil {
		t.Fatal("exact native output did not restore", err)
	}
	custody, _, err := s.owner.store.authenticateIssuance(ctx, generated)
	if err != nil {
		t.Fatal(err)
	}
	challenge, _ := custody.challenge.Bindings()
	scope, _ := challenge.Continuation.DigestScope()
	code, _ := authcode.NewOneTimeCode(deliveredCode)
	matched, err := s.owner.store.codec.verifier.Compare(scope, challenge.Digest, code)
	if err != nil || !matched {
		t.Fatal("restored original digest differs from actually delivered code", err)
	}
	origin, action, selected := firstPasswordAuthorization(challenge.Continuation)
	want, _ := input.request.continuation.Bindings()
	wantOrigin, wantAction, _ := want.Authorization.OTPFirstPasswordSession()
	originFields, _ := sessionpg.OriginalSessionFields(origin)
	wantFields, _ := sessionpg.OriginalSessionFields(wantOrigin)
	if !selected || action != wantAction || !reflect.DeepEqual(originFields, wantFields) || challenge.ExpiresAt.After(action.ExpiresAt) {
		t.Fatal("native original source/action/deadline renewed")
	}
	// This issuer does not open the legacy generic Check/Signin consuming arm.
	if _, _, _, err := source.restoreSource(ctx, request.TenantID, request.UserID, request.Caller, request.Flow, command); err == nil {
		t.Fatal("new first-password arm entered legacy consuming source")
	}
}
