//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/faustbrian/go-audit"
	auditpg "github.com/faustbrian/go-audit/postgres"
	auth "github.com/faustbrian/go-authentication/v2"
	authcode "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/otp"
	otppg "github.com/faustbrian/go-identity/otp/postgres"
	"github.com/faustbrian/go-identity/password"
	passwordpg "github.com/faustbrian/go-identity/password/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/risk"
	riskpg "github.com/faustbrian/go-identity/risk/postgres"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	primitive "github.com/faustbrian/go-password/v2"
	database "github.com/faustbrian/go-postgres"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
	"github.com/jackc/pgx/v5"
)

func TestReferencePostgresNativeFirstPasswordService(t *testing.T) {
	for _, mode := range []string{"commit", "wrong-code", "stale-source", "rollback", "lost-ack", "authz-outage", "authz-stale"} {
		t.Run(mode, func(t *testing.T) {
			fixture := &referenceFirstPasswordSourceFixture{afterSignin: func(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, workers reference.WorkerSet, messages <-chan string, source referenceFirstPasswordSource) {
				proveReferenceNativeFirstPassword(t, ctx, f, features, workers, messages, source, mode)
			}}
			proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, firstPasswordSource: fixture}, false, true, false, false, true, false)
			if !fixture.proven {
				t.Fatal("real passwordless account and OTP source were not exercised")
			}
		})
	}
}

// This explicit test policy is not a source, factor or successful-code verdict.
// It binds the actual account and selected target; current domain owners still
// have to authorize the original session/identifier/factor in their real Work.
type referenceNativeFirstPasswordPolicy struct{ user identity.UserID }

func (p referenceNativeFirstPasswordPolicy) Decide(ctx context.Context, dc authorization.DecisionContext) (authorization.Decision, error) {
	if err := ctx.Err(); err != nil {
		return authorization.Decision{}, err
	}
	if dc.PolicyRevision == 9 && dc.Request.Tenant == otpTenant && dc.Request.Subject.Kind == authorization.SubjectUser && dc.Request.Subject.ID == authorization.SubjectID(p.user) && dc.Request.Resource.Type == "identity.user" && dc.Request.Resource.ID == authorization.ResourceID(p.user) && (dc.Request.Action == "identity.password.set" || dc.Request.Action == "identity.password.set.recover") {
		return authorization.Decision{Outcome: authorization.Allow, Revision: 9}, nil
	}
	return (referenceRegistrationPolicy{}).Decide(ctx, dc)
}

func firstPasswordNativeEvaluation(t *testing.T, f liveStores) risk.Evaluator {
	t.Helper()
	a := f.config.DurableAdmission
	if a == nil {
		t.Fatal("native first-password proof requires the genuine durable admission profile")
	}
	store, err := riskpg.NewDurableCounterStore(riskpg.DurableCounterConfig{Pool: f.pool, Schema: a.Schema, Namespace: a.Namespace, Policy: a.Policy, Keys: a.Keys, ReplayKey: a.ReplayKey, Tenants: a.Tenants, MaximumRecords: a.MaximumRecords, Timeout: a.Timeout})
	if err != nil {
		t.Fatal(err)
	}
	counters, err := risk.NewCounterCoordinator(risk.CounterCoordinatorConfig{Policy: a.Policy, Keys: a.Keys, Store: store, Clock: time.Now, Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	sink, err := auditpg.New(f.pool.Raw(), auditpg.Config{})
	if err != nil {
		t.Fatal(err)
	}
	evaluation, err := risk.NewEvaluator(risk.EvaluatorConfig{Policy: a.Policy, Counters: &counters, Clock: time.Now, Timeout: 2 * time.Second, DecisionAudit: &risk.DecisionAuditConfig{PolicyID: f.config.OTP.RiskPolicyID, Timeout: time.Second, Delivery: audit.RecorderConfig{Sink: sink, Mode: audit.DeliveryFailClosed}, OnLoss: func(ctx context.Context, lost risk.DecisionDelivery) error {
		_, err := sink.Append(ctx, lost.Record())
		return err
	}}})
	if err != nil {
		t.Fatal(err)
	}
	return evaluation
}

type referenceNativeFirstPasswordFixture struct {
	config        passwordpg.FirstPasswordConfig
	requestKeys   kernel.RequestKeyConfig
	keys          *keyring.Provider
	evaluation    risk.Evaluator
	sendCommandID identity.CommandID
	code          authcode.OneTimeCode
	wrongCode     authcode.OneTimeCode
	providerCalls interface{ Load() int32 }
}

func prepareReferenceNativeFirstPassword(t *testing.T, ctx context.Context, f liveStores, workers reference.WorkerSet, messages <-chan string, source referenceFirstPasswordSource) referenceNativeFirstPasswordFixture {
	t.Helper()
	c := f.config
	o := c.OTP
	evaluation := firstPasswordNativeEvaluation(t, f)
	keys, err := keyring.New(map[string][]byte{"issue-envelope": bytes.Repeat([]byte{0x71}, 32)})
	if err != nil {
		t.Fatal(err)
	}
	crypto, err := envelope.NewService(keys)
	if err != nil {
		t.Fatal(err)
	}
	profile, checks, err := o.Policy.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	profile.Purpose = otp.PurposeStepUp
	codeProfile, err := otp.NewCodeProfile(profile)
	if err != nil {
		t.Fatal(err)
	}
	policy, err := otp.NewAttemptPolicy(codeProfile, otp.CheckPolicySpec{LockoutAfter: checks.LockoutAfter})
	if err != nil {
		t.Fatal(err)
	}
	query := kernel.CommandQueryPolicy{Clock: clock.System{}, Authorization: referenceNativeFirstPasswordPolicy{source.user}, PolicyVersion: 9}
	coordinator := o.Signin.Coordinator
	coordinator.QueryPolicy, coordinator.AdmissionPolicy = &query, &query
	requestKeys := o.RequestKeys
	requestKeys.Namespace, requestKeys.Policy = "reference-native-first-password", query
	store := o.Store
	store.PreAuth, store.PreAuthCookieKeys = sessionpg.Config{}, nil
	send := otppg.SendConfig{Store: store, Codec: o.Codec, Delivery: c.Delivery.Enqueue.Custody, Coordinator: coordinator, RequestKeys: requestKeys, Risk: risk.AuthenticationAdmissionCustodyConfig{Evaluation: evaluation, ConfigurationID: "reference-first-password-send", Keys: o.RiskKeys}, Policy: policy, TemplateID: o.TemplateID, TemplateVersion: o.TemplateVersion, LocaleChain: o.LocaleChain, Templates: c.Delivery.Templates, ProviderVersion: o.ProviderVersion, PolicyID: "native-first-password", PolicyVersion: 9, IntentKey: o.IntentKey, IdentifierKey: o.IdentifierKey, Timeout: o.Timeout}
	issuer, err := otppg.NewFirstPasswordIssuer(f.pool, otppg.FirstPasswordIssuerConfig{Send: send, Source: otppg.FirstPasswordSessionConfig{Store: o.Signin.Session, Profile: o.Signin.Profile, RetainedTokenKeys: map[uint32][]byte{11: bytes.Repeat([]byte{0x79}, 32)}, FreshnessLimit: 15 * time.Minute}, ActionPolicy: query}, crypto)
	if err != nil {
		t.Fatal("native first-password issuer composition", err)
	}
	if err := issuer.Initialize(ctx); err != nil {
		t.Fatal(err)
	}
	key, _ := identity.NewIdempotencyKey([]byte("native-first-password-issued-step-up"))
	destination, err := otp.NewDestinationInput("passwordless-new@example.invalid")
	if err != nil {
		t.Fatal("original verified fixture destination is invalid")
	}
	submission := otp.SendRequest{TenantID: otpTenant, UserID: source.user, Caller: source.caller, Flow: source.flow, Channel: otp.ChannelEmail, Destination: destination, Purpose: otp.PurposeStepUp, TargetID: "password", IdempotencyKey: key, Network: "127.0.0.1", Device: "native-first-password"}
	if err := submission.Validate(); err != nil {
		t.Fatal("native step-up request lacks complete original input", err)
	}
	issued, err := issuer.Send(ctx, submission)
	if err != nil || issued.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("real original OTP source did not issue native first-password step-up", err, issued.Outcome)
	}
	if _, err := workers.ProcessDeliveryOne(ctx, 0); err != nil {
		t.Fatal(err)
	}
	var delivered string
	select {
	case delivered = <-messages:
	case <-ctx.Done():
		t.Fatal("actual sender never received native step-up code")
	}
	code, err := authcode.NewOneTimeCode(delivered)
	if err != nil {
		t.Fatal("native delivered step-up code invalid")
	}
	screening := c.PasswordSignup.Native.Screening
	screeningConfig := registrationRiskPolicyConfig(3, false)
	screeningConfig.HIBP = risk.HIBPPolicy{CacheTTL: time.Hour, Operations: []risk.Action{"identity.password.set"}}
	screening.Policy, err = risk.NewPolicy(screeningConfig)
	if err != nil {
		t.Fatal(err)
	}
	var providerCalls interface{ Load() int32 }
	screening.Collect, providerCalls = registrationScreening(t, screening.Policy, "identity.password.set")
	screening.Now = time.Now
	counters, err := riskpg.NewRepository(c.PasswordSignup.Counters)
	if err != nil {
		t.Fatal(err)
	}
	config := passwordpg.FirstPasswordConfig{Repository: c.PasswordSignin.Native.Repository, Coordinator: coordinator, Issuer: issuer, Counters: counters, Screening: screening, CredentialID: "password", PolicyID: send.PolicyID, AttemptKeyVersion: o.Signin.CurrentAttemptKeyVersion}
	wrong := "000000"
	if wrong == delivered {
		wrong = "111111"
	}
	wrongCode, err := authcode.NewOneTimeCode(wrong)
	if err != nil {
		t.Fatal("wrong-code fixture is invalid")
	}
	return referenceNativeFirstPasswordFixture{config: config, requestKeys: requestKeys, keys: keys, evaluation: evaluation, sendCommandID: issued.CommandID, code: code, wrongCode: wrongCode, providerCalls: providerCalls}
}

func proveReferenceNativeFirstPassword(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, workers reference.WorkerSet, messages <-chan string, source referenceFirstPasswordSource, mode string) {
	t.Helper()
	fixture := prepareReferenceNativeFirstPassword(t, ctx, f, workers, messages, source)
	config, evaluation := fixture.config, fixture.evaluation
	providerCalls := fixture.providerCalls
	if mode == "authz-outage" || mode == "authz-stale" {
		// Only the owner's first-password authorization (it names the target
		// attribute) fails; issuance and kernel admission keep the real policy.
		admission := *config.Coordinator.AdmissionPolicy
		admission.Authorization = referenceFirstPasswordAuthorizationOutage{next: admission.Authorization, stale: mode == "authz-stale"}
		config.Coordinator.AdmissionPolicy = &admission
	}
	pool := f.pool
	var fault *completionCommitFault
	if mode == "lost-ack" {
		fault = &completionCommitFault{}
		pool = firstPasswordNativeLostCommitPool(t, ctx, f.pool, fault)
	}
	service, err := passwordpg.NewFirstPasswordService(pool, config)
	if err != nil {
		t.Fatal("native Password first-set composition", err)
	}
	snapshot := firstPasswordOriginalSessionSnapshot(t, ctx, f, source)
	command, _ := identity.NewCommandID()
	secret, err := primitive.NewSecret([]byte("synthetic-native-first-password"))
	if err != nil {
		t.Fatal(err)
	}
	defer secret.Destroy()
	r := passwordpg.FirstPasswordRequest{TenantID: otpTenant, UserID: source.user, CommandID: command, SendCommandID: fixture.sendCommandID, Flow: source.flow, Code: fixture.code, Password: secret, Caller: source.caller, Network: "127.0.0.1"}
	if mode == "wrong-code" {
		r.Code = fixture.wrongCode
	}
	if mode == "stale-source" {
		s, _ := source.session.Bindings()
		if _, err := f.pool.Raw().Exec(ctx, `UPDATE session_store.sessions SET state='revoked' WHERE tenant_id=$1 AND session_id=$2`, otpTenant, s.SessionID); err != nil {
			t.Fatal(err)
		}
	}
	if mode == "rollback" {
		// Sequence advancement survives rollback and proves the real success
		// audit INSERT followed provisional material; early denial cannot pass.
		if _, err := f.pool.Raw().Exec(ctx, `CREATE SEQUENCE audit.first_password_material_reached; ALTER TABLE audit.records ADD CONSTRAINT first_password_material_stop CHECK(action<>'identity.password.set' OR outcome<>1 OR nextval('audit.first_password_material_reached')<0) NOT VALID`); err != nil {
			t.Fatal(err)
		}
	}
	if fault != nil {
		fault.armed.Store(true)
	}
	out, setErr := service.Set(ctx, r)
	if mode == "authz-outage" || mode == "authz-stale" {
		if !errors.As(setErr, new(identity.UnavailableError)) || errors.As(setErr, new(identity.ForbiddenError)) || out.Outcome == identity.CommitOutcomeCommitted || out.CredentialVersion != 0 || providerCalls.Load() != 0 {
			t.Fatal("authorization outage was not a retryable unavailable first password", mode, setErr, out.Outcome)
		}
		firstPasswordAssertMaterial(t, ctx, f, source.user, false)
		var used int
		if err := f.pool.Raw().QueryRow(ctx, `SELECT used_attempts FROM otp_store.challenges WHERE tenant_id=$1 AND challenge_id=$2`, otpTenant, string(fixture.sendCommandID)).Scan(&used); err != nil || used != 0 {
			t.Fatal("authorization outage charged the one-time code", err, used)
		}
		if firstPasswordOriginalSessionSnapshot(t, ctx, f, source) != snapshot {
			t.Fatal("authorization outage changed the original session or user epochs")
		}
		return
	}
	if mode == "wrong-code" || mode == "stale-source" || mode == "rollback" {
		if setErr == nil || out.Outcome == identity.CommitOutcomeCommitted || out.CredentialVersion != 0 {
			t.Fatal("wrong/stale/failed first-password input reported success", setErr, out.Outcome)
		}
		firstPasswordAssertMaterial(t, ctx, f, source.user, false)
		if mode == "wrong-code" {
			var used, failed int
			if err := f.pool.Raw().QueryRow(ctx, `SELECT used_attempts,failed_attempts FROM otp_store.challenges WHERE tenant_id=$1 AND challenge_id=$2`, otpTenant, string(fixture.sendCommandID)).Scan(&used, &failed); err != nil || used != 1 || failed != 1 {
				t.Fatal("native wrong-code charge was not exact", err, used, failed)
			}
		}
		if mode == "rollback" {
			var reached bool
			if err := f.pool.Raw().QueryRow(ctx, `SELECT is_called FROM audit.first_password_material_reached`).Scan(&reached); err != nil || !reached {
				t.Fatal("rollback did not reach actual post-material success audit", err)
			}
			if _, err := f.pool.Raw().Exec(ctx, `ALTER TABLE audit.records DROP CONSTRAINT first_password_material_stop; DROP SEQUENCE audit.first_password_material_reached`); err != nil {
				t.Fatal(err)
			}
		}
		if mode != "stale-source" && firstPasswordOriginalSessionSnapshot(t, ctx, f, source) != snapshot {
			t.Fatal("failed first-password creation mutated the original session/family or user epochs")
		}
		if mode != "stale-source" {
			if out.Outcome != identity.CommitOutcomeNotCommitted {
				t.Fatal("classified native denial/rollback lost its exact original aborted outcome", out.Outcome)
			}
			attempts := func() [2]int {
				t.Helper()
				var state [2]int
				if err := f.pool.Raw().QueryRow(ctx, `SELECT used_attempts,failed_attempts FROM otp_store.challenges WHERE tenant_id=$1 AND challenge_id=$2`, otpTenant, string(fixture.sendCommandID)).Scan(&state[0], &state[1]); err != nil {
					t.Fatal("original aborted-attempt accounting unavailable", err)
				}
				return state
			}
			beforeRecovery := attempts()
			restarted, err := passwordpg.NewFirstPasswordService(f.pool, config)
			if err != nil {
				t.Fatal(err)
			}
			q := identity.RecoveryQuery{CommandID: command, TenantID: otpTenant, UserID: source.user, RecordID: "password", ActorID: identity.ActorID(source.user), ActorKind: authorization.SubjectUser, OperationID: "identity.password.set"}
			for range 2 {
				history, recoveryErr := restarted.Recover(ctx, q, out.Recovery, source.caller)
				if history.Outcome != identity.CommitOutcomeNotCommitted || history.CommandID != command || history.CredentialVersion != 0 || providerCalls.Load() != 1 || attempts() != beforeRecovery {
					t.Fatal("original aborted-outcome recovery changed effects or repeated password/code work", recoveryErr, history.Outcome)
				}
			}
			firstPasswordAssertMaterial(t, ctx, f, source.user, false)
			if firstPasswordOriginalSessionSnapshot(t, ctx, f, source) != snapshot {
				t.Fatal("aborted-outcome recovery changed the original session/family or user epochs")
			}
		}
		return
	}
	if mode == "lost-ack" {
		if setErr == nil || out.Outcome != identity.CommitOutcomeUnknown || out.CredentialVersion != 0 || !fault.hit.Load() {
			t.Fatal("lost COMMIT acknowledgement did not retain original uncertainty", setErr, out.Outcome)
		}
	} else if setErr != nil || out.Outcome != identity.CommitOutcomeCommitted || out.CredentialVersion != 1 {
		t.Fatal("real native OTP consumption did not create an initial password", setErr, out.Outcome)
	}
	firstPasswordAssertMaterial(t, ctx, f, source.user, true)
	if firstPasswordOriginalSessionSnapshot(t, ctx, f, source) != snapshot {
		t.Fatal("initial password replaced, renewed or invalidated original session authority")
	}
	restarted, err := passwordpg.NewFirstPasswordService(f.pool, config)
	if err != nil {
		t.Fatal(err)
	}
	q := identity.RecoveryQuery{CommandID: command, TenantID: otpTenant, UserID: source.user, RecordID: "password", ActorID: identity.ActorID(source.user), ActorKind: authorization.SubjectUser, OperationID: "identity.password.set"}
	for range 2 {
		history, err := restarted.Recover(ctx, q, out.Recovery, source.caller)
		if err != nil || history.Outcome != identity.CommitOutcomeCommitted || history.CommandID != command || history.CredentialVersion != 1 || providerCalls.Load() != 1 {
			t.Fatal("original OTP-aware recovery changed outcome or repeated screening", err, history.Outcome)
		}
	}
	// An existing command is not another password attempt; recovery does not
	// route through Set or silently replace its random prepared verifier.
	if replay, err := restarted.Set(ctx, r); err == nil || replay.Outcome == identity.CommitOutcomeCommitted || providerCalls.Load() != 1 {
		t.Fatal("existing command re-entered password screening or code comparison")
	}
	var finalized, attempts int
	if err := f.pool.Raw().QueryRow(ctx, `SELECT used_attempts,(state='finalized')::int FROM otp_store.challenges WHERE tenant_id=$1 AND challenge_id=$2`, otpTenant, string(fixture.sendCommandID)).Scan(&attempts, &finalized); err != nil || attempts != 1 || finalized != 1 {
		t.Fatal("OTP was not consumed once with password material", err, attempts, finalized)
	}
	firstPasswordProvePasswordSignin(t, ctx, f, features, evaluation, source.user, secret)
}

func firstPasswordOriginalSessionSnapshot(t *testing.T, ctx context.Context, f liveStores, source referenceFirstPasswordSource) string {
	t.Helper()
	s, _ := source.session.Bindings()
	var snapshot string
	if err := f.pool.Raw().QueryRow(ctx, `SELECT jsonb_build_array(to_jsonb(s),to_jsonb(f),u.authority_version::text,u.identifier_version::text,u.credential_version::text)::text FROM session_store.sessions s JOIN session_store.families f USING(tenant_id,family_id) JOIN identity.users u ON u.tenant_id=s.tenant_id AND u.user_id=s.user_id WHERE s.tenant_id=$1 AND s.session_id=$2`, otpTenant, s.SessionID).Scan(&snapshot); err != nil {
		t.Fatal(err)
	}
	return snapshot
}

func firstPasswordAssertMaterial(t *testing.T, ctx context.Context, f liveStores, user identity.UserID, present bool) {
	t.Helper()
	want := 0
	if present {
		want = 1
	}
	var references, material, audits, lifecycle int
	if err := f.pool.Raw().QueryRow(ctx, `SELECT (SELECT count(*) FROM identity.credential_references WHERE tenant_id=$1 AND user_id=$2 AND kind=1),(SELECT count(*) FROM identity_password.credentials WHERE tenant_id=$1 AND user_id=$2),(SELECT count(*) FROM audit.records WHERE tenant_id=$1 AND actor_id=$2 AND action='identity.password.set' AND outcome=1 AND subject_id='password'),(SELECT count(*) FROM public.identity_outbox_bindings b JOIN identity.commands c USING(command_id) WHERE c.tenant_id=$1 AND c.purpose='identity.password.set')`, otpTenant, string(user)).Scan(&references, &material, &audits, &lifecycle); err != nil || references != want || material != want || audits != want || lifecycle != want {
		t.Fatal("native first-password atomic effects diverged", err, references, material, audits, lifecycle)
	}
}

func firstPasswordProvePasswordSignin(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, evaluation risk.Evaluator, user identity.UserID, secret primitive.Secret) {
	t.Helper()
	native := f.config.PasswordSignin.Native
	native.Transport, native.CSRFKey, native.Issuance.Cookie = password.BearerSignin, session.CSRFKey{}, session.CookiePolicy{}
	native.Risk.Evaluation = evaluation
	signin, err := passwordpg.NewSigninService(f.pool, native)
	if err != nil {
		t.Fatal(err)
	}
	preauth, err := features.PasswordPreAuth()
	if err != nil {
		t.Fatal(err)
	}
	remember, err := session.ResolveRememberPolicy(session.BrowserSession, f.config.HTTPPreAuth.Lifetime)
	if err != nil {
		t.Fatal(err)
	}
	prepared, err := preauth.Prepare(ctx, session.PreAuthPrepareInput{CommandID: commandIDForReference(t), TenantID: otpTenant, CorrelationID: "native-first-password-login", Remember: remember})
	if err != nil {
		t.Fatal(err)
	}
	issued, err := preauth.Issue(ctx, prepared)
	if err != nil || issued.CommitOutcome != identity.CommitOutcomeCommitted {
		t.Fatal("real native password signin browser was not issued", err)
	}
	flow, err := issued.Flow.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	wire, err := issued.Token.Reveal()
	if err != nil {
		t.Fatal(err)
	}
	caller := authorization.DecisionContext{PolicyRevision: 9, Request: authorization.Request{Tenant: otpTenant, Subject: authorization.Subject{Kind: authorization.SubjectServiceAccount, ID: authorization.SubjectID(f.config.PasswordSignin.PreAuth.ActorID)}, Action: "identity.password.signin", Resource: authorization.Resource{Type: "identity.user"}, Environment: authorization.Environment{Time: time.Now().UTC()}}}
	out, err := signin.Signin(ctx, password.SigninRequest{TenantID: otpTenant, PreAuthID: flow.Binding.ID, Cookie: auth.NewBearerCredential(wire), Identifier: "passwordless-new@example.invalid", Password: secret, Remember: remember, Origin: flow.Binding.Intent.Origin, CallbackURL: flow.Binding.Intent.CallbackURL, Caller: caller, Network: "127.0.0.1", Device: "native-first-password-login"})
	bindings, bindingErr := out.Issuance.Session.Bindings()
	if err != nil || bindingErr != nil || out.State != authcode.SignInStateAuthenticated || out.Issuance.CommitOutcome != identity.CommitOutcomeCommitted || bindings.UserID != user {
		t.Fatal("actual new password did not authenticate the original account", err, bindingErr)
	}
}

func firstPasswordNativeLostCommitPool(t *testing.T, ctx context.Context, original *database.Pool, fault *completionCommitFault) *database.Pool {
	t.Helper()
	pool, err := database.Connect(ctx, database.Config{DSN: original.Raw().Config().ConnConfig.ConnString(), MaxConns: 4, Configure: func(config *database.PoolConfig) error {
		config.ConnConfig.DefaultQueryExecMode = pgx.QueryExecModeDescribeExec
		config.ConnConfig.DialFunc = func(ctx context.Context, network, address string) (net.Conn, error) {
			conn, err := fault.dial(ctx, network, address)
			if err != nil {
				return nil, err
			}
			return &firstPasswordNativeCommitConn{completionCommitConn: conn.(*completionCommitConn)}, nil
		}
		return nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		bounded, stop := context.WithTimeout(context.Background(), 3*time.Second)
		defer stop()
		if err := pool.Close(bounded); err != nil {
			t.Error(err)
		}
	})
	return pool
}

type firstPasswordNativeCommitConn struct{ *completionCommitConn }

func (c *firstPasswordNativeCommitConn) Write(p []byte) (int, error) {
	if c.fault.armed.Load() && bytes.Contains(p, []byte("INSERT INTO identity_password.credentials(")) {
		c.mutation.Store(true)
	}
	return c.completionCommitConn.Write(p)
}

// referenceFirstPasswordAuthorizationOutage fails only the owner's own
// first-password decision, either with a Decide error or a stale revision.
type referenceFirstPasswordAuthorizationOutage struct {
	next  authorization.Service
	stale bool
}

func (p referenceFirstPasswordAuthorizationOutage) Decide(ctx context.Context, dc authorization.DecisionContext) (authorization.Decision, error) {
	if _, owner := dc.Request.Resource.Attributes["identity.otp.first-password.target"]; owner {
		if p.stale {
			return authorization.Decision{Outcome: authorization.Allow, Revision: dc.PolicyRevision + 1}, nil
		}
		return authorization.Decision{}, authorization.ErrDecisionUnavailable
	}
	return p.next.Decide(ctx, dc)
}
