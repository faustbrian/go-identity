//go:build integration

package anonymouspostgres_test

import (
	"bytes"
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/faustbrian/go-audit"
	auditpg "github.com/faustbrian/go-audit/postgres"
	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/anonymous"
	anonymouspg "github.com/faustbrian/go-identity/anonymous/postgres"
	"github.com/faustbrian/go-identity/risk"
	riskpg "github.com/faustbrian/go-identity/risk/postgres"
	"github.com/faustbrian/go-identity/session"
	migrations "github.com/faustbrian/go-migrations/v3"
)

func anonymousCaptchaFixture(t *testing.T, f publicAnonymousFixture, outcome risk.CaptchaOutcome) (anonymouspg.SigninCaptchaConfig, risk.AuthenticationAdmissionCustodyConfig, *atomic.Int32) {
	t.Helper()
	policy, err := f.riskPolicy.WithAnonymousSigninCaptcha()
	if err != nil {
		t.Fatal(err)
	}
	for _, source := range []migrations.Source{
		riskpg.CaptchaMigrationSource{Schema: "risk_store", Version: 60},
		riskpg.CaptchaScopeMigrationSource{Schema: "risk_store", Version: 61},
		riskpg.CaptchaUseMigrationSource{Schema: "risk_store", Version: 62},
	} {
		history, err := source.Load(f.ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, migration := range history {
			if _, err := f.pool.Raw().Exec(f.ctx, migration.UpSQL()); err != nil {
				t.Fatal(err)
			}
		}
	}
	replayKey, err := risk.NewCaptchaReplayKey(1, bytes.Repeat([]byte{71}, 32))
	if err != nil {
		t.Fatal(err)
	}
	replay, err := risk.NewCaptchaReplayPolicy(risk.CaptchaReplayPolicyConfig{Policy: policy, Provider: "turnstile", Site: "anonymous-site", APIProfile: "siteverify/v0", ConfigurationVersion: "anonymous-v1", MaxTokenBytes: 8192, Keys: []risk.CaptchaReplayKey{replayKey}})
	if err != nil {
		t.Fatal(err)
	}
	var calls atomic.Int32
	issuer := risk.CaptchaEvidenceIssuerConfig{Replay: replay, API: "siteverify", Version: "v0", Tier: "free", Capabilities: risk.CaptchaCapabilities{Hostname: true, Action: true}, Hostnames: []string{"example.test"}, ExpectedAction: "anonymous-signin", Lifetime: time.Minute, Timeout: time.Second, Clock: time.Now, Keys: []risk.EvidenceKey{f.evidence}, Verify: func(ctx context.Context, request risk.CaptchaVerificationRequest) (risk.CaptchaObservation, error) {
		calls.Add(1)
		flow, err := request.Flow.Bindings()
		_, bounded := ctx.Deadline()
		if err != nil || !bounded || flow.Kind != risk.FlowPreAuth || flow.Operation != "identity.anonymous.signin" || flow.PreAuthTransaction == "" || flow.PreAuthTransaction != flow.AnonymousFlow || flow.ChallengeID != flow.PreAuthTransaction || flow.Subject != "" || flow.Session != "" || !bytes.Equal(request.Token, []byte("anonymous-provider-response")) {
			return risk.CaptchaObservation{}, risk.ErrInvalidEvidenceRequest
		}
		now := time.Now().UTC()
		return risk.CaptchaObservation{Flow: request.Flow, CommandID: request.CommandID, Provider: "turnstile", Site: "anonymous-site", APIProfile: "siteverify/v0", ConfigurationVersion: "anonymous-v1", API: "siteverify", Version: "v0", Tier: "free", Outcome: outcome, Hostname: risk.CaptchaString{Available: true, Value: "example.test"}, Action: risk.CaptchaString{Available: true, Value: "anonymous-signin"}, ObservedAt: now, ExpiresAt: now.Add(time.Minute)}, nil
	}}
	custody, err := risk.NewCaptchaEvidenceCustody(issuer)
	if err != nil {
		t.Fatal(err)
	}
	repository, err := riskpg.NewRepository(riskpg.Config{Schema: "risk_store", PolicyVersion: 1, EvidenceKeys: issuer.Keys, EnvelopeKeys: map[string][]byte{"current": bytes.Repeat([]byte{72}, 32)}, CurrentEnvelopeKey: "current", CaptchaCustody: []risk.CaptchaEvidenceCustody{custody}, RetainCaptchaOriginal: true})
	if err != nil {
		t.Fatal(err)
	}
	store, err := riskpg.NewDurableCounterStore(riskpg.DurableCounterConfig{Pool: f.pool, Schema: "risk_store", Namespace: "anonymous-captcha", Policy: policy, Keys: []risk.CounterDigestKey{f.counterKey}, ReplayKey: bytes.Repeat([]byte{73}, 32), Tenants: []string{"AAAAAAAAAAAAAAAAAAAAAQ"}, MaximumRecords: 1000, Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	counters, err := risk.NewCounterCoordinator(risk.CounterCoordinatorConfig{Policy: policy, Store: store, Clock: time.Now, Timeout: time.Second, Keys: []risk.CounterDigestKey{f.counterKey}})
	if err != nil {
		t.Fatal(err)
	}
	sink, err := auditpg.New(f.pool.Raw(), auditpg.Config{})
	if err != nil {
		t.Fatal(err)
	}
	policyID, _ := identity.NewCommandID()
	evaluator, err := risk.NewEvaluator(risk.EvaluatorConfig{Policy: policy, Counters: &counters, Clock: time.Now, Timeout: 2 * time.Second, DecisionAudit: &risk.DecisionAuditConfig{PolicyID: string(policyID), Timeout: time.Second, Delivery: audit.RecorderConfig{Sink: sink, Mode: audit.DeliveryFailClosed}, OnLoss: func(ctx context.Context, delivery risk.DecisionDelivery) error {
		_, err := sink.Append(ctx, delivery.Record())
		return err
	}}})
	if err != nil {
		t.Fatal(err)
	}
	return anonymouspg.SigninCaptchaConfig{ConfigurationID: "anonymous-captcha-v1", Repository: repository, Issuer: issuer}, risk.AuthenticationAdmissionCustodyConfig{Evaluation: evaluator, ConfigurationID: "anonymous-captcha-risk-v1", Keys: issuer.Keys}, &calls
}

func anonymousCaptchaCounts(t *testing.T, f publicAnonymousFixture) [3]int64 {
	t.Helper()
	var counts [3]int64
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT (SELECT count(*) FROM anonymous_store.subjects),(SELECT count(*) FROM session_store.sessions),(SELECT count(*) FROM risk_store.captcha_issued_evidence WHERE state='finalized')`).Scan(&counts[0], &counts[1], &counts[2]); err != nil {
		t.Fatal(err)
	}
	return counts
}

func TestNativeAnonymousSigninCaptchaRetainsOriginal(t *testing.T) {
	f := newPublicAnonymousFixture(t)
	captcha, admission, calls := anonymousCaptchaFixture(t, f, risk.CaptchaSolved)
	config := f.config
	config.Risk = admission
	service, err := anonymouspg.NewSigninServiceWithCaptcha(f.pool, config, f.keys, captcha)
	if err != nil {
		t.Fatal(err)
	}
	request := f.fresh()
	before := anonymousCaptchaCounts(t, f)
	ordinary, err := service.Signin(f.ctx, request)
	if err == nil || ordinary.Session.Token != (session.Token{}) || ordinary.CSRFToken != (session.CSRFToken{}) || calls.Load() != 0 || anonymousCaptchaCounts(t, f) != before {
		t.Fatal("selected service admitted ordinary signin")
	}
	result, err := service.SigninWithCaptcha(f.ctx, request, []byte("anonymous-provider-response"))
	if err != nil || result.Outcome != identity.CommitOutcomeCommitted || result.Session.Token == (session.Token{}) || result.CSRFToken == (session.CSRFToken{}) || result.Replayed || calls.Load() != 1 {
		t.Fatal("selected anonymous signin did not deliver original commit", err, result.Outcome)
	}
	spec, err := result.Session.Session.Bindings()
	if err != nil || spec.Remember != request.Remember || spec.Authentication.Kind != session.AuthenticationAnonymous {
		t.Fatal("anonymous session lost original policy")
	}
	reader, err := anonymouspg.NewSessionService(f.pool, anonymouspg.SessionServiceConfig{Repository: config.Repository, Sessions: config.Sessions, Profile: config.Profile, Validation: session.ServiceConfig{Profile: session.StorageStatefulOpaque, Clock: clock.System{}, MaximumDuration: 3 * time.Second, ClockUncertainty: time.Millisecond, Audience: config.Profile.Audience, LookupKeys: []session.DigestKey{f.lookupKey}}})
	if err != nil {
		t.Fatal(err)
	}
	credential, err := session.NewCredential(session.CredentialBearer, result.Session.Token)
	if err != nil {
		t.Fatal(err)
	}
	guest, err := reader.Get(f.ctx, session.GetRequest{TenantID: request.TenantID, Credential: credential})
	if err != nil || !guest.Recognized {
		t.Fatal("CAPTCHA-selected guest cannot use its native session", err)
	}
	var consumed bool
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT state='consumed' FROM session_store.preauth_transactions WHERE tenant_id=$1 AND flow_id=$2`, string(request.TenantID), string(request.PreAuthID)).Scan(&consumed); err != nil || !consumed {
		t.Fatal("original preauth was not consumed", err)
	}
	want := [3]int64{before[0] + 1, before[1] + 1, before[2] + 1}
	if anonymousCaptchaCounts(t, f) != want {
		t.Fatal("guest/session/evidence were not committed together")
	}
	replayed, err := service.SigninWithCaptcha(f.ctx, request, []byte("anonymous-provider-response"))
	if err != nil || !replayed.Replayed || replayed.Session.Token != (session.Token{}) || replayed.CSRFToken != (session.CSRFToken{}) || calls.Load() != 1 || anonymousCaptchaCounts(t, f) != want {
		t.Fatal("original retry regenerated work or delivery", err)
	}
	restarted, err := anonymouspg.NewSigninServiceWithCaptcha(f.pool, config, f.keys, captcha)
	if err != nil {
		t.Fatal(err)
	}
	recovered, err := restarted.RecoverSignin(f.ctx, anonymous.SigninRecoveryRequest{Recovery: result.Recovery, Cookie: request.Cookie, Caller: request.Caller.Clone(), Origin: request.Origin, Network: request.Network, Device: request.Device})
	if err != nil || recovered.Outcome != identity.CommitOutcomeCommitted || recovered.Session.Token != (session.Token{}) || recovered.CSRFToken != (session.CSRFToken{}) || calls.Load() != 1 || anonymousCaptchaCounts(t, f) != want {
		t.Fatal("recovery reran provider or revealed credentials", err)
	}
}

func TestNativeAnonymousSigninCaptchaDenial(t *testing.T) {
	f := newPublicAnonymousFixture(t)
	captcha, admission, calls := anonymousCaptchaFixture(t, f, risk.CaptchaRejected)
	config := f.config
	config.Risk = admission
	service, err := anonymouspg.NewSigninServiceWithCaptcha(f.pool, config, f.keys, captcha)
	if err != nil {
		t.Fatal(err)
	}
	request := f.fresh()
	before := anonymousCaptchaCounts(t, f)
	result, err := service.SigninWithCaptcha(f.ctx, request, []byte("anonymous-provider-response"))
	if err == nil || result.Session.Token != (session.Token{}) || result.CSRFToken != (session.CSRFToken{}) || calls.Load() != 1 || anonymousCaptchaCounts(t, f) != before {
		t.Fatal("rejected CAPTCHA created a guest or session")
	}
	var issued bool
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT state='issued' FROM session_store.preauth_transactions WHERE tenant_id=$1 AND flow_id=$2`, string(request.TenantID), string(request.PreAuthID)).Scan(&issued); err != nil || !issued {
		t.Fatal("denial consumed original preauth", err)
	}
}
