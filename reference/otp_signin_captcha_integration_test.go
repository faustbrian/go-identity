//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	bearer "github.com/faustbrian/go-authentication/v2"
	auth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/otp"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/risk"
)

type otpCaptchaReferencePolicy struct{}

func (otpCaptchaReferencePolicy) Decide(ctx context.Context, c authorization.DecisionContext) (authorization.Decision, error) {
	if c.Request.Action == "identity.risk.captcha-issue" && c.Request.Tenant == otpTenant && c.PolicyRevision == 9 {
		action, _ := c.Request.Attributes["identity.captcha.operation"].String()
		if action == "identity.otp.signin" {
			return authorization.Decision{Outcome: authorization.Allow, Revision: 9}, nil
		}
	}
	return (otpReferenceSigninPolicy{}).Decide(ctx, c)
}

func TestReferencePostgresOTPSigninCaptchaAtomicConsumer(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	f := newLiveStoresProfile(t, ctx, false, true)
	c, deps, worker := otpGraphConfiguration(t, f.config)
	configureReferenceSignin(t, &c)
	configureReferencePreAuth(t, &c)
	profiles := []risk.Profile{
		{Class: risk.Authentication, Phase: risk.BeforeCredential, Dimensions: []risk.Dimension{risk.TenantDimension, risk.NetworkDimension, risk.DeviceDimension, risk.IdentifierDimension}, Window: 5 * time.Minute, Limit: 10, ThresholdAction: risk.Throttle, EvidenceTTL: 5 * time.Minute, Unknown: risk.DenyUnknown, MaxCounters: 4, RequiredSignals: []string{"velocity"}},
		{Class: risk.CredentialMutation, Phase: risk.ReserveWithCommand, Dimensions: []risk.Dimension{risk.TenantDimension, risk.SubjectDimension, risk.SessionDimension, risk.NetworkDimension}, Window: 15 * time.Minute, Limit: 5, ThresholdAction: risk.Deny, EvidenceTTL: 15 * time.Minute, Unknown: risk.DenyUnknown, MaxCounters: 4, RequiredSignals: []string{"velocity"}},
		{Class: risk.Privileged, Phase: risk.ReserveWithCommand, Dimensions: []risk.Dimension{risk.TenantDimension, risk.ActorDimension, risk.ResourceDimension, risk.NetworkDimension}, Window: time.Hour, Limit: 20, ThresholdAction: risk.Deny, EvidenceTTL: 15 * time.Minute, Unknown: risk.DenyUnknown, MaxCounters: 4, RequiredSignals: []string{"velocity"}},
		{Class: risk.StateNeutralRead, Phase: risk.BeforeReturn, Dimensions: []risk.Dimension{risk.TenantDimension, risk.SubjectOrNetworkDimension}, Window: time.Minute, Limit: 120, ThresholdAction: risk.Throttle, EvidenceTTL: time.Minute, Unknown: risk.StepUpWithIndependentFactor, MaxCounters: 2, RequiredSignals: []string{"velocity"}},
	}
	selectedPolicy, err := risk.NewPolicy(risk.PolicyConfig{Version: 3, Limits: risk.VelocityLimits{MaxDimensions: 4, MaxCounters: 16, MaxWindow: time.Hour, MaxLimit: 120, KeyBytes: 64, RetryAfterMax: time.Hour}, Profiles: profiles})
	if err != nil {
		t.Fatal(err)
	}
	c.Velocity.Native.Policy = selectedPolicy
	selectDurableReferenceAdmission(&c)
	policy := otpCaptchaReferencePolicy{}
	c.OTP.RequestKeys.Policy.Authorization = policy
	c.OTP.Signin.Coordinator.QueryPolicy.Authorization = policy
	c.OTP.Coordinator.QueryPolicy = c.OTP.Signin.Coordinator.QueryPolicy
	codes := make(chan auth.OneTimeCode, 1)
	deps.PostgreSQL = f.pool
	deps.DeliverySender = otpSigninCapture{codes: codes}
	key, err := risk.NewCaptchaReplayKey(1, bytes.Repeat([]byte{0x81}, 32))
	if err != nil {
		t.Fatal(err)
	}
	var verifies atomic.Int32
	profile := reference.OTPSigninCaptchaConfiguration{ConfigurationID: "otp-captcha-v1", Schema: "otp_captcha", Replay: risk.CaptchaReplayPolicyConfig{Provider: "turnstile", Site: "fixture", APIProfile: "siteverify/v0", ConfigurationVersion: "fixture-v1", MaxTokenBytes: 8192, Keys: []risk.CaptchaReplayKey{key}}, EnvelopeKeys: map[string][]byte{"wrap": bytes.Repeat([]byte{0x82}, 32)}, CurrentEnvelopeKey: "wrap"}
	profile.Issuer = risk.CaptchaEvidenceIssuerConfig{API: "siteverify", Version: "v0", Tier: "free", Capabilities: risk.CaptchaCapabilities{Hostname: true}, Hostnames: []string{"example.invalid"}, Lifetime: time.Minute, Timeout: time.Second, Clock: func() time.Time { return time.Now().UTC() }, Keys: c.OTP.RiskKeys, Verify: func(_ context.Context, r risk.CaptchaVerificationRequest) (risk.CaptchaObservation, error) {
		verifies.Add(1)
		now := time.Now().UTC()
		observation := risk.CaptchaObservation{Flow: r.Flow, CommandID: r.CommandID, Provider: "turnstile", Site: "fixture", APIProfile: "siteverify/v0", ConfigurationVersion: "fixture-v1", API: "siteverify", Version: "v0", Tier: "free", Outcome: risk.CaptchaSolved, Hostname: risk.CaptchaString{Available: true, Value: "example.invalid"}, ObservedAt: now, ExpiresAt: now.Add(time.Minute)}
		switch string(r.Token) {
		case "wrong":
			observation.Outcome = risk.CaptchaRejected
		case "expired":
			observation.ExpiresAt = now
		case "foreign":
			in, _ := r.Flow.Bindings()
			in.AnonymousFlow = "other"
			observation.Flow, _ = risk.NewFlowContext(in)
		}
		return observation, nil
	}}
	stores, err := reference.ComposeStoresWithOTPSigninCaptcha(c, deps, profile)
	if err != nil {
		t.Fatal("selected native composition", err)
	}
	defer stores.Close(context.Background())
	providers, err := reference.ComposeProviders(stores)
	if err != nil {
		t.Fatal(err)
	}
	workers, err := reference.ComposeWorkers(stores, providers, worker)
	if err != nil {
		t.Fatal(err)
	}
	features, err := reference.ComposeFeatures(stores, providers, workers)
	if err != nil {
		t.Fatal(err)
	}
	install := applyRequest(t, ctx, stores, []reference.ModuleID{"identity/postgres", "identity/risk/postgres", "identity/otp/postgres", "identity/session/postgres", "identity/delivery/postgres", "authorization/postgres", "audit/postgres", "outbox/postgres", "outbox/postgres/identity"})
	if out, err := stores.ReferenceMigrationApply(ctx, install); err != nil || out.Result.State() != reference.MigrationApplied {
		t.Fatal("selected native migration apply", err)
	}
	defer func() {
		if _, err := f.pool.Raw().Exec(context.Background(), `DROP OWNED BY audit_writer,audit_reader,audit_retention; DROP ROLE audit_writer,audit_reader,audit_retention`); err != nil {
			t.Error("owned audit roles cleanup", err)
		}
	}()
	if _, err := f.pool.Raw().Exec(ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version,authority_version,identifier_version,credential_version) VALUES('AAAAAAAAAAAAAAAAAAAAAQ','AAAAAAAAAAAAAAAAAAAAAg','active',1,1,1,1);
INSERT INTO authorization_subject_authorities VALUES('AAAAAAAAAAAAAAAAAAAAAQ','users','AAAAAAAAAAAAAAAAAAAAAg',1);
INSERT INTO identity.identifiers(tenant_id,user_id,identifier_id,kind,canonical_value,verified,is_primary,version,verification_state,verification_version,verified_at) VALUES('AAAAAAAAAAAAAAAAAAAAAQ','AAAAAAAAAAAAAAAAAAAAAg','email','email','recipient@example.invalid',true,true,1,2,1,clock_timestamp())`); err != nil {
		t.Fatal("owned recipient fixture", err)
	}
	if err := features.Initialize(ctx); err != nil {
		t.Fatal(err)
	}
	flow := issueOTPGraphPreAuth(t, ctx, features)
	destination, _ := otp.NewDestinationInput("recipient@example.invalid")
	idempotency, _ := identity.NewIdempotencyKey([]byte("otp-captcha-send"))
	request := otp.SendRequest{TenantID: otpTenant, Caller: authorization.DecisionContext{PolicyRevision: 9, Request: authorization.Request{Subject: authorization.Subject{Kind: authorization.SubjectServiceAccount, ID: "AAAAAAAAAAAAAAAAAAAAAw"}, Tenant: otpTenant, Action: "identity.otp.send", Resource: authorization.Resource{Type: "identity.request-admission", ID: "identity.otp.send"}}}, Flow: flow, Channel: otp.ChannelEmail, Destination: destination, Purpose: otp.PurposeSignin, TargetID: "login", Network: "192.0.2.8", Device: "reference-device", IdempotencyKey: idempotency}
	sender, err := features.OTP()
	if err != nil {
		t.Fatal(err)
	}
	sent, err := sender.Send(ctx, request)
	if err != nil {
		t.Fatal("native send", err)
	}
	if _, err := workers.ProcessDeliveryOne(ctx, 0); err != nil {
		t.Fatal(err)
	}
	code := <-codes
	signin, err := features.OTPSigninCaptcha()
	if err != nil {
		t.Fatal(err)
	}
	login := otp.SigninRequest{TenantID: request.TenantID, Caller: request.Caller, Flow: flow, SendCommandID: sent.CommandID, Code: code}
	snapshot := func() [4]int {
		var counts [4]int
		if err := f.pool.Raw().QueryRow(ctx, `SELECT (SELECT count(*) FROM otp_store.challenges WHERE state='finalized'),(SELECT count(*) FROM session_store.preauth_transactions WHERE state='consumed'),(SELECT count(*) FROM session_store.session_issuances),(SELECT count(*) FROM otp_captcha.captcha_issued_evidence WHERE state='finalized')`).Scan(&counts[0], &counts[1], &counts[2], &counts[3]); err != nil {
			t.Fatal(err)
		}
		return counts
	}
	ordinary, _ := features.OTPSignin()
	if _, err := ordinary.Signin(ctx, login); err == nil {
		t.Fatal("plain signin bypassed selected CAPTCHA")
	}
	for _, token := range []string{"wrong", "expired", "foreign"} {
		result, err := signin.SigninWithCaptcha(ctx, login, []byte(token))
		if err == nil || result.SessionID != "" || snapshot() != ([4]int{}) {
			t.Fatal("invalid CAPTCHA changed protected state", token, err)
		}
	}
	bad := login
	_, flowID, _, _ := flow.Bindings()
	bad.Flow, _ = otp.NewPreAuthSendFlow(identity.PreAuthTransactionID(flowID), bearer.NewBearerCredential(strings.Repeat("Z", 42)+"A"))
	before := verifies.Load()
	if _, err := signin.SigninWithCaptcha(ctx, bad, []byte("valid")); err == nil || verifies.Load() != before {
		t.Fatal("foreign flow reached provider verification")
	}
	result, err := signin.SigninWithCaptcha(ctx, login, []byte("valid"))
	if err != nil || result.Issuance.CommitOutcome != identity.CommitOutcomeCommitted || snapshot() != ([4]int{1, 1, 1, 1}) {
		t.Fatal("OTP CAPTCHA session did not commit atomically", err, result.Issuance.CommitOutcome)
	}
	if _, err := result.Issuance.Token.Reveal(); err != nil {
		t.Fatal("authenticated session token absent", err)
	}
	if _, err := result.CSRFToken.Reveal(); err != nil {
		t.Fatal("authenticated session synchronizer absent", err)
	}
	history, err := signin.RecoverSignin(ctx, otp.SigninRecoveryRequest{TenantID: login.TenantID, Caller: login.Caller, Flow: flow, Recovery: result.Recovery})
	if err != nil || !history.Issuance.Replayed || history.SessionID != result.SessionID {
		t.Fatal("native recovery lost original result", err)
	}
	before = verifies.Load()
	if _, err := signin.SigninWithCaptcha(ctx, login, []byte("valid")); err == nil || snapshot() != ([4]int{1, 1, 1, 1}) || verifies.Load() != before {
		t.Fatal("consumed original flow repeated provider or effects")
	}
}
