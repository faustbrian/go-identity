//go:build integration

package passwordpostgres

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/faustbrian/go-audit"
	auditpg "github.com/faustbrian/go-audit/postgres"
	identity "github.com/faustbrian/go-identity"
	password "github.com/faustbrian/go-identity/password"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/risk"
	riskpostgres "github.com/faustbrian/go-identity/risk/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	primitive "github.com/faustbrian/go-password/v2"
	database "github.com/faustbrian/go-postgres"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
)

func TestNativeSignupCaptchaRuntimeIntegration(t *testing.T) {
	testNativeSigninPhaseIntegration(t, "signup captcha runtime", testNativeSignupCaptchaRuntime)
}

// The verifier callback is the provider trust edge, not a live-provider test.
// Signup, durable counting, evidence, capability, audit and delivery owners are
// native; the outer fixture owns its fresh database and unchanged default flow.
func testNativeSignupCaptchaRuntime(t *testing.T, ctx context.Context, pool *database.Pool, _ *SignupService, c SignupConfig, keys *keyring.Provider, fresh func(string, byte) password.SignupRequest) {
	t.Helper()
	policy := signupCaptchaRuntimePolicy(t, false)
	// The selected signup owns a retained original preparation declaration.
	// The default signup fixture has only the earlier admission profile.
	base := kernel.AdmissionPreparationMigrationSource{Base: kernel.PreparationMigrationSource{Base: kernel.MigrationSource{}, Version: 21}, Version: 22}
	history, err := (kernel.CounterPreparationMigrationSource{Base: base, Version: 23}).Load(ctx)
	if err != nil {
		t.Fatal("signup CAPTCHA preparation migration load", err)
	}
	for _, migration := range history {
		if migration.Version() == 23 {
			if _, err := pool.Raw().Exec(ctx, migration.UpSQL()); err != nil {
				t.Fatal("signup CAPTCHA preparation migration install", err)
			}
		}
	}
	for _, source := range []migrations.Source{
		riskpostgres.MigrationSource{Schema: "signup_captcha_risk", Version: 40},
		riskpostgres.CaptchaMigrationSource{Schema: "signup_captcha_risk", Version: 41},
		riskpostgres.CaptchaScopeMigrationSource{Schema: "signup_captcha_risk", Version: 42},
		riskpostgres.CaptchaUseMigrationSource{Schema: "signup_captcha_risk", Version: 43},
		riskpostgres.DurableCounterMigrationSource{Schema: "signup_captcha_risk", Version: 44},
	} {
		history, err := source.Load(ctx)
		if err != nil {
			t.Fatal("signup CAPTCHA migration load", err)
		}
		for _, migration := range history {
			if _, err := pool.Raw().Exec(ctx, migration.UpSQL()); err != nil {
				t.Fatal("signup CAPTCHA migration install", err)
			}
		}
	}

	request := fresh("captcha-signup@example.test", 'Q')
	request.CaptchaToken = []byte("synthetic-native-signup-captcha-response")
	defer clear(request.CaptchaToken)
	var verifications, fallbackReads atomic.Int32
	c.Captcha = signupCaptchaConfigFixture(t, func() {})
	replayKey, err := risk.NewCaptchaReplayKey(1, bytes.Repeat([]byte{21}, 32))
	if err != nil {
		t.Fatal(err)
	}
	c.Captcha.Issuer.Replay, err = risk.NewCaptchaReplayPolicy(risk.CaptchaReplayPolicyConfig{Policy: policy, Provider: "turnstile", Site: "signup-site", APIProfile: "siteverify/v0", ConfigurationVersion: "signup-v1", MaxTokenBytes: 8192, Keys: []risk.CaptchaReplayKey{replayKey}})
	if err != nil {
		t.Fatal(err)
	}
	c.Captcha.Issuer.Clock = time.Now
	var issuanceCommand string
	c.Captcha.Issuer.Verify = func(verifyContext context.Context, input risk.CaptchaVerificationRequest) (risk.CaptchaObservation, error) {
		verifications.Add(1)
		flow, err := input.Flow.Bindings()
		_, bounded := verifyContext.Deadline()
		if err != nil || !bounded || verifyContext.Err() != nil || !bytes.Equal(input.Token, request.CaptchaToken) || flow.Kind != risk.FlowPreAuth || flow.Tenant != string(request.TenantID) || flow.Operation != "identity.password.signup" || flow.AnonymousFlow != string(request.PreAuthID) || flow.PreAuthTransaction != string(request.PreAuthID) || flow.ChallengeID != string(request.PreAuthID) || flow.Subject != "" || flow.Session != "" || flow.Actor != "" {
			return risk.CaptchaObservation{}, risk.ErrInvalidEvidenceRequest
		}
		issuanceCommand = input.CommandID
		now := time.Now().UTC()
		return risk.CaptchaObservation{Flow: input.Flow, CommandID: input.CommandID, Provider: "turnstile", Site: "signup-site", APIProfile: "siteverify/v0", ConfigurationVersion: "signup-v1", API: "siteverify", Version: "v0", Tier: "free", Outcome: risk.CaptchaSolved, Hostname: risk.CaptchaString{Available: true, Value: "identity.test"}, Origin: risk.CaptchaString{Available: true, Value: "https://identity.test"}, ScoreAvailable: true, Score: 0.9, ObservedAt: now, ExpiresAt: now.Add(time.Minute)}, nil
	}
	custody, err := risk.NewCaptchaEvidenceCustody(c.Captcha.Issuer)
	if err != nil {
		t.Fatal(err)
	}
	c.Captcha.Repository, err = riskpostgres.NewRepository(riskpostgres.Config{Schema: "signup_captcha_risk", PolicyVersion: 3, EvidenceKeys: c.Captcha.Issuer.Keys, EnvelopeKeys: map[string][]byte{"current": bytes.Repeat([]byte{24}, 32)}, CurrentEnvelopeKey: "current", CaptchaCustody: []risk.CaptchaEvidenceCustody{custody}, RetainCaptchaOriginal: true})
	if err != nil {
		t.Fatal(err)
	}
	c.Risk = signupCaptchaRuntimeAdmission(t, pool, policy, c.Captcha.Issuer.Keys, &fallbackReads)
	if _, err := NewSignupService(pool, c, keys); !errors.Is(err, password.ErrPasswordWork) {
		t.Fatal("selected CAPTCHA composition accepted ordinary password screening", err)
	}
	c.Screening.Policy = signupCaptchaRuntimePolicy(t, true)
	var screens atomic.Int32
	collect := c.Screening.Collect
	c.Screening.Collect = func(ctx context.Context, scope risk.Context, candidate primitive.Secret) ([]risk.Signal, error) {
		if verifications.Load() != 1 {
			return nil, password.ErrPasswordWork
		}
		screens.Add(1)
		return collect(ctx, scope, candidate)
	}
	service, err := NewSignupService(pool, c, keys)
	if err != nil {
		t.Fatal("native CAPTCHA signup composition", err)
	}

	type effects struct {
		users, passwords, grants, deliveries, evidence, commands, attempts int
	}
	readEffects := func() effects {
		t.Helper()
		var got effects
		if err := pool.Raw().QueryRow(ctx, `SELECT
 (SELECT count(*) FROM identity.users),
 (SELECT count(*) FROM identity_password.credentials),
 (SELECT count(*) FROM public.capability_identity_one_use),
 (SELECT count(*) FROM identity.delivery_intents),
 (SELECT count(*) FROM signup_captcha_risk.captcha_issued_evidence),
 (SELECT count(*) FROM identity.commands),
 (SELECT count(*) FROM signup_captcha_risk.durable_counter_attempts)`).Scan(&got.users, &got.passwords, &got.grants, &got.deliveries, &got.evidence, &got.commands, &got.attempts); err != nil {
			t.Fatal("native CAPTCHA signup effect inspection", err)
		}
		return got
	}
	before := readEffects()
	missing := request
	missing.CaptchaToken = nil
	if result, err := service.Signup(ctx, missing); !errors.Is(err, password.ErrPasswordWork) || result.Outcome == identity.CommitOutcomeCommitted {
		t.Fatal("selected CAPTCHA admitted missing token", err)
	}
	if readEffects() != before || verifications.Load() != 0 || fallbackReads.Load() != 0 {
		t.Fatal("missing CAPTCHA token reached provider or persisted effects")
	}

	result, err := service.Signup(ctx, request)
	if err != nil || result.Validate() != nil || result.Outcome != identity.CommitOutcomeCommitted || result.Replayed || !result.VerificationRequired || result.SubjectID != "" || result.SessionID != "" {
		t.Fatalf("native CAPTCHA signup did not commit neutral verification outcome: outcome=%v verifies=%d fallback=%d before=%+v after=%+v: %v", result.Outcome, verifications.Load(), fallbackReads.Load(), before, readEffects(), err)
	}
	query, _, err := result.Recovery.Bindings()
	if err != nil {
		t.Fatal("native CAPTCHA signup omitted original recovery", err)
	}
	command := base64Command(t, result.Recovery)
	issuanceID, err := base64.RawURLEncoding.Strict().DecodeString(issuanceCommand)
	if err != nil || len(issuanceID) != 16 || issuanceCommand == string(query.CommandID) {
		t.Fatal("provider verification did not belong to distinct native issuance")
	}
	var users, passwords, grants, deliveries, finalized int
	if err := pool.Raw().QueryRow(ctx, `SELECT
 (SELECT count(*) FROM identity.users WHERE tenant_id=$1 AND user_id IN (SELECT user_id FROM identity.registration_bindings WHERE command_id=$2)),
 (SELECT count(*) FROM identity_password.credentials WHERE tenant_id=$1 AND user_id IN (SELECT user_id FROM identity.registration_bindings WHERE command_id=$2)),
 (SELECT count(*) FROM public.capability_identity_one_use WHERE origin_command_id=$3),
 (SELECT count(*) FROM identity.delivery_intents WHERE command_id=$2),
 (SELECT count(*) FROM signup_captcha_risk.captcha_issued_evidence WHERE tenant_id=$1 AND command_id=$4 AND consumer_command_id=$2 AND consumer_purpose='identity.password.signup' AND anonymous_flow_id=$5 AND state='finalized' AND terminal_at>=reserved_at AND terminal_at<expires_at)`, string(request.TenantID), command, string(query.CommandID), issuanceID, string(request.PreAuthID)).Scan(&users, &passwords, &grants, &deliveries, &finalized); err != nil || users != 1 || passwords != 1 || grants != 1 || deliveries != 1 || finalized != 1 {
		t.Fatal("signup and native CAPTCHA consumption did not commit exactly one original effect each", err)
	}
	want := before
	want.users++
	want.passwords++
	want.grants++
	want.deliveries++
	want.evidence++
	want.commands += 2
	want.attempts++
	if readEffects() != want || verifications.Load() != 1 || fallbackReads.Load() != 0 || screens.Load() != 1 {
		t.Fatal("signup bypassed owned CAPTCHA admission or duplicated original effects")
	}

	restarted, err := NewSignupService(pool, c, keys)
	if err != nil {
		t.Fatal("reconstructed native CAPTCHA signup composition", err)
	}
	again, err := restarted.Signup(ctx, request)
	if err != nil || again.Validate() != nil || again.Outcome != identity.CommitOutcomeCommitted || !again.Replayed || again.Recovery != result.Recovery || again.VerificationRequired != result.VerificationRequired || again.SubjectID != "" || again.SessionID != "" {
		t.Fatal("native CAPTCHA signup restart lost exact original replay", err)
	}
	changed := request
	changed.CaptchaToken = []byte("synthetic-changed-signup-captcha-response")
	defer clear(changed.CaptchaToken)
	_, err = restarted.Signup(ctx, changed)
	var conflict identity.ConflictError
	if !errors.As(err, &conflict) {
		t.Fatal("changed CAPTCHA token replaced original keyed signup", err)
	}
	if readEffects() != want || verifications.Load() != 1 || fallbackReads.Load() != 0 || screens.Load() != 1 {
		t.Fatal("exact replay or conflicting CAPTCHA token reverified or changed original effects")
	}

	uncertain := fresh("uncertain-captcha-signup@example.test", 'R')
	uncertain.CaptchaToken = []byte("synthetic-uncertain-provider-response")
	defer clear(uncertain.CaptchaToken)
	uncertainProfile := *c.Captcha
	uncertainProfile.ConfigurationID = "signup-captcha-unavailable-v1"
	var uncertainReads atomic.Int32
	uncertainProfile.Issuer.Verify = func(context.Context, risk.CaptchaVerificationRequest) (risk.CaptchaObservation, error) {
		uncertainReads.Add(1)
		return risk.CaptchaObservation{}, risk.ErrEvidenceUnavailable
	}
	c.Captcha = &uncertainProfile
	unavailable, err := NewSignupService(pool, c, keys)
	if err != nil {
		t.Fatal("uncertain provider test composition", err)
	}
	unknown, err := unavailable.Signup(ctx, uncertain)
	var unknownCommit identity.UnknownCommitError
	if !errors.As(err, &unknownCommit) || unknown.Outcome != identity.CommitOutcomeUnknown || uncertainReads.Load() != 1 {
		t.Fatal("uncertain provider did not retain original started generation", err)
	}
	want.commands++
	want.attempts++
	if readEffects() != want || screens.Load() != 1 || fallbackReads.Load() != 0 {
		t.Fatal("uncertain provider caused proof, hash or signup effects")
	}
	restarted, err = NewSignupService(pool, c, keys)
	if err != nil {
		t.Fatal("uncertain provider restart composition", err)
	}
	pending, _ := restarted.Signup(ctx, uncertain)
	if pending.Outcome == identity.CommitOutcomeCommitted || pending.Recovery != unknown.Recovery || readEffects() != want || uncertainReads.Load() != 1 || screens.Load() != 1 || fallbackReads.Load() != 0 {
		t.Fatal("started generation retried provider or changed its original custody")
	}
}

func signupCaptchaRuntimePolicy(t *testing.T, screening bool) risk.Policy {
	t.Helper()
	profiles := []risk.Profile{
		{Class: risk.Authentication, Phase: risk.BeforeCredential, Dimensions: []risk.Dimension{risk.TenantDimension, risk.NetworkDimension, risk.DeviceDimension, risk.IdentifierDimension}, Window: 5 * time.Minute, Limit: 10, ThresholdAction: risk.Throttle, EvidenceTTL: 5 * time.Minute, Unknown: risk.DenyUnknown, MaxCounters: 4},
		{Class: risk.CredentialMutation, Phase: risk.ReserveWithCommand, Dimensions: []risk.Dimension{risk.TenantDimension, risk.SubjectDimension, risk.SessionDimension, risk.NetworkDimension}, Window: 15 * time.Minute, Limit: 5, ThresholdAction: risk.Deny, EvidenceTTL: 15 * time.Minute, Unknown: risk.DenyUnknown, MaxCounters: 4},
		{Class: risk.Privileged, Phase: risk.ReserveWithCommand, Dimensions: []risk.Dimension{risk.TenantDimension, risk.ActorDimension, risk.ResourceDimension, risk.NetworkDimension}, Window: time.Hour, Limit: 20, ThresholdAction: risk.Deny, EvidenceTTL: 15 * time.Minute, Unknown: risk.DenyUnknown, MaxCounters: 4},
		{Class: risk.StateNeutralRead, Phase: risk.BeforeReturn, Dimensions: []risk.Dimension{risk.TenantDimension, risk.SubjectOrNetworkDimension}, Window: time.Minute, Limit: 120, ThresholdAction: risk.Throttle, EvidenceTTL: time.Minute, Unknown: risk.StepUpWithIndependentFactor, MaxCounters: 2},
	}
	for index := range profiles {
		profiles[index].RequiredSignals = []string{"status", "velocity", "captcha"}
	}
	config := risk.PolicyConfig{Version: 3, Profiles: profiles, Limits: risk.VelocityLimits{MaxDimensions: 4, MaxCounters: 16, MaxWindow: time.Hour, MaxLimit: 120, KeyBytes: 64, RetryAfterMax: time.Hour}}
	if screening {
		config.HIBP = risk.HIBPPolicy{CacheTTL: time.Hour, Operations: []risk.Action{"identity.password.signup"}}
	}
	policy, err := risk.NewPolicy(config)
	if err != nil {
		t.Fatal(err)
	}
	return policy
}

func signupCaptchaRuntimeAdmission(t *testing.T, pool *database.Pool, policy risk.Policy, evidenceKeys []risk.EvidenceKey, fallbackReads *atomic.Int32) risk.AuthenticationAdmissionCustodyConfig {
	t.Helper()
	dimensionKey, err := risk.NewCounterDigestKey(1, bytes.Repeat([]byte{25}, 32))
	if err != nil {
		t.Fatal(err)
	}
	store, err := riskpostgres.NewDurableCounterStore(riskpostgres.DurableCounterConfig{Pool: pool, Schema: "signup_captcha_risk", Namespace: "signup-captcha", Policy: policy, Keys: []risk.CounterDigestKey{dimensionKey}, ReplayKey: bytes.Repeat([]byte{26}, 32), Tenants: []string{signinTestTenant}, MaximumRecords: 1000, Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	counters, err := risk.NewCounterCoordinator(risk.CounterCoordinatorConfig{Policy: policy, Keys: []risk.CounterDigestKey{dimensionKey}, Store: store, Clock: time.Now, Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	sink, err := auditpg.New(pool.Raw(), auditpg.Config{})
	if err != nil {
		t.Fatal(err)
	}
	policyID, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	evaluation, err := risk.NewEvaluator(risk.EvaluatorConfig{Policy: policy, Counters: &counters, Clock: time.Now, Timeout: 2 * time.Second,
		Sources: []risk.Source{
			{Name: "status", Version: "signup-captcha-status-v1", Timeout: time.Second, Read: func(ctx context.Context, scope risk.Context) (risk.Signal, error) {
				return risk.Signal{Tenant: scope.Tenant, Operation: scope.Operation, Attempt: scope.Attempt, Name: "status", State: risk.SignalClean, Trust: risk.ServerVerified, ObservedAt: scope.Now, ExpiresAt: scope.Now.Add(time.Minute)}, ctx.Err()
			}},
			{Name: "captcha", Version: "signup-captcha-native-v1", Timeout: time.Second, Read: func(context.Context, risk.Context) (risk.Signal, error) {
				fallbackReads.Add(1)
				return risk.Signal{}, risk.ErrEvidenceUnavailable
			}},
		},
		DecisionAudit: &risk.DecisionAuditConfig{PolicyID: string(policyID), Timeout: time.Second, Delivery: audit.RecorderConfig{Sink: sink, Mode: audit.DeliveryFailClosed}, OnLoss: func(ctx context.Context, lost risk.DecisionDelivery) error {
			_, err := sink.Append(ctx, lost.Record())
			return err
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	return risk.AuthenticationAdmissionCustodyConfig{Evaluation: evaluation, ConfigurationID: "signup-captcha-risk-v1", Keys: evidenceKeys}
}
