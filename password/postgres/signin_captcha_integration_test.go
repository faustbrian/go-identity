//go:build integration

package passwordpostgres

import (
	"bytes"
	"context"
	"encoding/base64"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/faustbrian/go-audit"
	auditpg "github.com/faustbrian/go-audit/postgres"
	auth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	password "github.com/faustbrian/go-identity/password"
	"github.com/faustbrian/go-identity/risk"
	riskpostgres "github.com/faustbrian/go-identity/risk/postgres"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	primitive "github.com/faustbrian/go-password/v2"
	database "github.com/faustbrian/go-postgres"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
	lifecyclepg "github.com/faustbrian/go-transactional-outbox/postgres/identity"
)

func TestNativeSigninCaptchaActivationIntegration(t *testing.T) {
	testNativeSigninPhaseIntegration(t, "signin captcha activation", func(t *testing.T, ctx context.Context, pool *database.Pool, _ *SignupService, signup SignupConfig, _ *keyring.Provider, _ func(string, byte) password.SignupRequest) {
		_, config := signinCaptchaServiceFixture(t, pool, signup)
		seedNativeBearerFactors(t, ctx, pool)
		request := signinCaptchaRequestFixture(t, ctx, pool, config)
		captcha, admission, verifications, fallbackReads := signinCaptchaRiskOwnerFixture(t, ctx, pool, request)
		config.Risk = admission
		var captchaClockReads atomic.Int32
		issuerClock := captcha.Issuer.Clock
		captcha.Issuer.Clock = func() time.Time {
			captchaClockReads.Add(1)
			return issuerClock()
		}
		var comparisons atomic.Int32
		config.Verifier.Now = func() time.Time {
			if verifications.Load() != 1 {
				t.Fatal("password comparison preceded authenticated CAPTCHA risk admission")
			}
			comparisons.Add(1)
			return time.Now()
		}
		service, err := NewSigninServiceWithCaptcha(pool, config, captcha)
		if err != nil {
			t.Fatal("selected native signin CAPTCHA composition", err)
		}
		before := signinCaptchaEffectCounts(t, ctx, pool)
		ordinary, err := service.Signin(ctx, request)
		if err == nil {
			t.Fatal("selected native service admitted ordinary signin")
		}
		signinCaptchaAssertNoSecrets(t, ordinary)
		if signinCaptchaEffectCounts(t, ctx, pool) != before || verifications.Load() != 0 {
			t.Fatal("ordinary signin on selected service persisted effects or verified CAPTCHA")
		}
		token := []byte("synthetic-native-signin-captcha-response")
		defer clear(token)
		result, err := service.SigninWithCaptcha(ctx, request, token)
		if err != nil || result.Validate() != nil || result.State != auth.SignInStateAuthenticated || result.Issuance.CommitOutcome != identity.CommitOutcomeCommitted || result.Issuance.Replayed || verifications.Load() != 1 || comparisons.Load() == 0 || fallbackReads.Load() != 0 {
			t.Fatal("selected CAPTCHA did not precede native password session commitment", err)
		}
		signinCaptchaAssertFlow(t, ctx, pool, request, "consumed")
		signinCaptchaAssertCurrentSession(t, ctx, service, request, result)
		var finalized int
		command, err := base64.RawURLEncoding.Strict().DecodeString(string(result.Issuance.CommandID))
		if err != nil {
			t.Fatal(err)
		}
		if err := pool.Raw().QueryRow(ctx, `SELECT count(*) FROM signup_captcha_risk.captcha_issued_evidence WHERE tenant_id=$1 AND anonymous_flow_id=$2 AND consumer_command_id=$3 AND consumer_purpose='identity.password.signin' AND state='finalized' AND terminal_at>=reserved_at AND terminal_at<expires_at`, string(request.TenantID), string(request.PreAuthID), command).Scan(&finalized); err != nil || finalized != 1 {
			t.Fatal("native signin did not finalize exact CAPTCHA use with its session", err)
		}
		want := before
		want[0]++
		want[1]++
		want[2] += 2 // The distinct CAPTCHA issuance and password session each emit their own lifecycle effect.
		if after := signinCaptchaEffectCounts(t, ctx, pool); after != want {
			t.Fatal("selected native signin did not persist exactly one protected effect set")
		}
		committedVerifications, committedComparisons := verifications.Load(), comparisons.Load()
		duplicate, err := service.SigninWithCaptcha(ctx, request, token)
		if err == nil {
			t.Fatal("consumed original CAPTCHA signin was accepted twice")
		}
		signinCaptchaAssertNoSecrets(t, duplicate)
		signinCaptchaAssertFlow(t, ctx, pool, request, "consumed")
		if comparisons.Load() != committedComparisons || signinCaptchaEffectCounts(t, ctx, pool) != want {
			t.Fatal("selected native duplicate repeated comparison or durable authentication effects")
		}
		// The original flow read proves immutable cookie/intent custody, not
		// current state. A fresh duplicate may reach the provider, but native
		// alias ownership must reject it without another consuming effect.
		if calls := verifications.Load() - committedVerifications; calls < 0 || calls > 1 {
			t.Fatal("selected native duplicate retried the provider within one attempt")
		}
		var evidence, winners, aliases int
		if err := pool.Raw().QueryRow(ctx, `SELECT
 (SELECT count(*) FROM signup_captcha_risk.captcha_issued_evidence WHERE tenant_id=$1 AND anonymous_flow_id=$2 AND consumer_command_id=$3 AND state='finalized'),
 (SELECT count(*) FROM signup_captcha_risk.captcha_replay_winners WHERE tenant_id=$1),
 (SELECT count(*) FROM signup_captcha_risk.captcha_replay_aliases WHERE tenant_id=$1)`, string(request.TenantID), string(request.PreAuthID), command).Scan(&evidence, &winners, &aliases); err != nil || evidence != 1 || winners != 1 || aliases != 1 {
			t.Fatal("selected native duplicate changed original finalized CAPTCHA ownership", err)
		}
		recoveryVerifications, recoveryComparisons, recoveryClockReads := verifications.Load(), comparisons.Load(), captchaClockReads.Load()
		restarted, err := NewSigninServiceWithCaptcha(pool, config, captcha)
		if err != nil {
			t.Fatal(err)
		}
		history, err := restarted.RecoverSignin(ctx, password.SigninRecoveryRequest{Recovery: result.Recovery, Cookie: request.Cookie, Caller: request.Caller, Origin: request.Origin, Network: request.Network, Device: request.Device})
		if err != nil || history.Validate() != nil || history.State != auth.SignInStateAuthenticated || history.SessionID != result.SessionID || history.Recovery != result.Recovery || !history.Issuance.Replayed || history.Issuance.CommitOutcome != identity.CommitOutcomeCommitted || history.Issuance.Session != (session.Session{}) || history.Issuance.Token != (session.Token{}) || history.CSRFToken != (session.CSRFToken{}) || history.Issuance.Cookie.Name != "" {
			t.Fatal("selected native restart recovery redelivered secrets or lost original history", err)
		}
		if verifications.Load() != recoveryVerifications {
			t.Fatal("selected native recovery invoked the CAPTCHA provider")
		}
		if comparisons.Load() != recoveryComparisons || captchaClockReads.Load() != recoveryClockReads {
			t.Fatal("selected native recovery reentered password work or CAPTCHA timing")
		}
		if signinCaptchaEffectCounts(t, ctx, pool) != want {
			t.Fatal("selected native recovery repeated durable authentication effects")
		}
	})
}

func TestNativeSigninCaptchaDenialIntegration(t *testing.T) {
	for _, mode := range []string{"missing-token", "provider-unavailable", "foreign-action", "foreign-flow", "expired-observation", "wrong-password-and-replay", "commit-denial", "finalization-crosses-expiry"} {
		t.Run(mode, func(t *testing.T) {
			testNativeSigninPhaseIntegration(t, "signin captcha denial", func(t *testing.T, ctx context.Context, pool *database.Pool, _ *SignupService, signup SignupConfig, _ *keyring.Provider, _ func(string, byte) password.SignupRequest) {
				_, config := signinCaptchaServiceFixture(t, pool, signup)
				seedNativeBearerFactors(t, ctx, pool)
				request := signinCaptchaRequestFixture(t, ctx, pool, config)
				captcha, admission, verifications, fallbackReads := signinCaptchaRiskOwnerFixture(t, ctx, pool, request)
				config.Risk = admission
				before := signinCaptchaEffectCounts(t, ctx, pool)
				probe := &signinPolicyTransactionProbe{t: t, before: before}
				probe.before[2]++ // CAPTCHA issuance precedes the protected password transaction.
				if mode == "commit-denial" || mode == "finalization-crosses-expiry" {
					config.SigninPolicy = probe
					if mode == "commit-denial" {
						probe.denyAt = 2
					}
				}
				verify := captcha.Issuer.Verify
				captcha.Issuer.Verify = func(call context.Context, input risk.CaptchaVerificationRequest) (risk.CaptchaObservation, error) {
					facts, err := verify(call, input)
					switch mode {
					case "provider-unavailable":
						return risk.CaptchaObservation{}, risk.ErrEvidenceUnavailable
					case "foreign-action":
						facts.Action.Value = "signup"
					case "foreign-flow":
						other, err := facts.Flow.Bindings()
						if err != nil {
							t.Fatal(err)
						}
						other.PreAuthTransaction = "other"
						facts.Flow, err = risk.NewFlowContext(other)
						if err != nil {
							t.Fatal(err)
						}
					case "expired-observation":
						facts.ExpiresAt = facts.ObservedAt
					case "finalization-crosses-expiry":
						facts.ExpiresAt = time.Now().UTC().Add(500 * time.Millisecond)
						probe.expire = facts.ExpiresAt
					}
					return facts, err
				}
				var comparisons atomic.Int32
				config.Verifier.Now = func() time.Time {
					comparisons.Add(1)
					if verifications.Load() != 1 || mode != "wrong-password-and-replay" && mode != "commit-denial" && mode != "finalization-crosses-expiry" {
						t.Fatal("rejected CAPTCHA reached password comparison")
					}
					return time.Now()
				}
				service, err := NewSigninServiceWithCaptcha(pool, config, captcha)
				if err != nil {
					t.Fatal("selected native CAPTCHA denial composition", err)
				}
				attempt := request
				if mode == "wrong-password-and-replay" {
					attempt.Password, err = primitive.NewSecret([]byte("synthetic-wrong-password"))
					if err != nil {
						t.Fatal(err)
					}
					t.Cleanup(attempt.Password.Destroy)
				}
				token := []byte("synthetic-native-signin-captcha-response")
				defer clear(token)
				if mode == "missing-token" {
					token = nil
				}
				result, err := service.SigninWithCaptcha(ctx, attempt, token)
				if mode == "wrong-password-and-replay" && err != nil {
					t.Fatal("wrong password lost its neutral noncommit", err)
				}
				signinCaptchaAssertNoSecrets(t, result)
				signinCaptchaAssertFlow(t, ctx, pool, request, "issued")
				after := signinCaptchaEffectCounts(t, ctx, pool)
				if after[0] != before[0] || after[1] != before[1] || fallbackReads.Load() != 0 {
					t.Fatal("denied native CAPTCHA signin retained password authentication effects")
				}
				if mode == "missing-token" && (verifications.Load() != 0 || after != before) {
					t.Fatal("missing CAPTCHA token reached provider or persisted effects")
				}
				if mode != "missing-token" && verifications.Load() != 1 {
					t.Fatal("native CAPTCHA denial retried or skipped selected verification")
				}
				if mode == "wrong-password-and-replay" {
					if comparisons.Load() == 0 {
						t.Fatal("genuine CAPTCHA did not precede wrong-password comparison")
					}
					priorComparisons := comparisons.Load()
					replay, err := service.SigninWithCaptcha(ctx, request, token)
					if err == nil {
						t.Fatal("same provider token admitted a different consuming attempt")
					}
					signinCaptchaAssertNoSecrets(t, replay)
					// A fresh issuance command resolves its own absence before the
					// provider call; the native reservation then rejects the retained
					// token alias. It must not reach another password comparison.
					if comparisons.Load() != priorComparisons || verifications.Load() != 2 || signinCaptchaEffectCounts(t, ctx, pool) != after {
						t.Fatal("CAPTCHA replay reached password comparison or repeated protected effects")
					}
					var evidence, winners, aliases int
					if err := pool.Raw().QueryRow(ctx, `SELECT
 (SELECT count(*) FROM signup_captcha_risk.captcha_issued_evidence WHERE tenant_id=$1 AND anonymous_flow_id=$2),
 (SELECT count(*) FROM signup_captcha_risk.captcha_replay_winners WHERE tenant_id=$1),
 (SELECT count(*) FROM signup_captcha_risk.captcha_replay_aliases WHERE tenant_id=$1)`, string(request.TenantID), string(request.PreAuthID)).Scan(&evidence, &winners, &aliases); err != nil || evidence != 1 || winners != 1 || aliases != 1 {
						t.Fatal("CAPTCHA replay replaced or duplicated original native token ownership", err)
					}
				}
				if mode == "commit-denial" || mode == "finalization-crosses-expiry" {
					// The post-credential denial rolls back and returns the
					// wrong-password result without a distinguishable error.
					if err != nil || result.State != auth.SignInStateRejected || probe.calls != 2 || result.Issuance.CommitOutcome != identity.CommitOutcomeNotCommitted || after[2] != before[2]+1 {
						t.Fatal("native final denial did not roll back password effects", err)
					}
					var released int
					command, decodeErr := base64.RawURLEncoding.Strict().DecodeString(string(result.Issuance.CommandID))
					if decodeErr != nil {
						t.Fatal(decodeErr)
					}
					if err := pool.Raw().QueryRow(ctx, `SELECT count(*) FROM signup_captcha_risk.captcha_issued_evidence WHERE tenant_id=$1 AND anonymous_flow_id=$2 AND consumer_command_id=$3 AND consumer_purpose='identity.password.signin' AND state='released' AND terminal_at>=reserved_at`, string(request.TenantID), string(request.PreAuthID), command).Scan(&released); err != nil || released != 1 {
						t.Fatal("known native rollback did not release its exact CAPTCHA reservation", err)
					}
				}
			})
		})
	}
}

func TestNativeSigninCaptchaRequiresKnownEmptyFactorsIntegration(t *testing.T) {
	for _, state := range []string{"absent", "enrolled"} {
		t.Run(state, func(t *testing.T) {
			testNativeSigninPhaseIntegration(t, "signin captcha factor authority", func(t *testing.T, ctx context.Context, pool *database.Pool, _ *SignupService, signup SignupConfig, _ *keyring.Provider, _ func(string, byte) password.SignupRequest) {
				_, config := signinCaptchaServiceFixture(t, pool, signup)
				if state == "enrolled" {
					seedNativeBearerFactors(t, ctx, pool)
					if _, err := pool.Raw().Exec(ctx, `UPDATE identity_mfa.factor_authorities SET version=version+1,active_factors=1 WHERE tenant_id=$1 AND user_id=$2`, signinTestTenant, signinTestUser); err != nil {
						t.Fatal("enrolled primary factor authority fixture", err)
					}
				}
				request := signinCaptchaRequestFixture(t, ctx, pool, config)
				captcha, admission, verifications, fallbackReads := signinCaptchaRiskOwnerFixture(t, ctx, pool, request)
				config.Risk = admission
				var comparisons atomic.Int32
				config.Verifier.Now = func() time.Time { comparisons.Add(1); return time.Now() }
				service, err := NewSigninServiceWithCaptcha(pool, config, captcha)
				if err != nil {
					t.Fatal(err)
				}
				before := signinCaptchaEffectCounts(t, ctx, pool)
				token := []byte("synthetic-native-signin-captcha-response")
				defer clear(token)
				result, err := service.SigninWithCaptcha(ctx, request, token)
				if !signinPostCredentialDenied(result, err) || comparisons.Load() == 0 || verifications.Load() != 1 || fallbackReads.Load() != 0 || result.Challenge != (password.MFAChallengeResult{}) {
					t.Fatal("selected SFA signin did not reject missing or enrolled factor authority", err)
				}
				signinCaptchaAssertNoSecrets(t, result)
				signinCaptchaAssertFlow(t, ctx, pool, request, "issued")
				after := signinCaptchaEffectCounts(t, ctx, pool)
				if after[0] != before[0] || after[1] != before[1] || after[2] != before[2]+1 {
					t.Fatal("ineligible factor authority retained a session, password proof or unrelated effect")
				}
			})
		})
	}
}

// The provider verifier is the deliberate trust-edge fixture. Issuance,
// encrypted original custody, exact use resolution, counters and audit are
// native. This proves risk admission only, not password or session commitment.
func TestNativeSigninCaptchaRiskPrerequisiteIntegration(t *testing.T) {
	testNativeSigninPhaseIntegration(t, "signin captcha risk prerequisite", func(t *testing.T, ctx context.Context, pool *database.Pool, _ *SignupService, signup SignupConfig, _ *keyring.Provider, _ func(string, byte) password.SignupRequest) {
		_, config := signinCaptchaServiceFixture(t, pool, signup)
		request := signinCaptchaRequestFixture(t, ctx, pool, config)
		captcha, admission, verifications, fallbackReads := signinCaptchaRiskOwnerFixture(t, ctx, pool, request)
		consumer, err := identity.NewCommandID()
		if err != nil {
			t.Fatal(err)
		}
		flow, err := risk.NewFlowContext(risk.FlowContextInput{Kind: risk.FlowPreAuth, Tenant: string(request.TenantID), Operation: "identity.password.signin", AnonymousFlow: string(request.PreAuthID), PreAuthTransaction: string(request.PreAuthID), ChallengeID: string(request.PreAuthID), RequestFingerprint: base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{31}, 32))})
		if err != nil {
			t.Fatal(err)
		}
		before := signinCaptchaEffectCounts(t, ctx, pool)
		use := signinCaptchaIssueUseFixture(t, ctx, pool, config, captcha.Repository, captcha.Issuer, request, flow, consumer)
		scope := risk.Context{Tenant: string(request.TenantID), Operation: "identity.password.signin", Attempt: string(consumer)}
		subject := risk.Subject{Network: request.Network, Device: request.Device, IdentifierDigest: strings.Repeat("a", 64)}
		evaluate := risk.EvaluateRequest{Context: scope, Phase: risk.NonIssuing, Subject: subject, Attribution: &risk.DecisionAttribution{CommandID: consumer, CorrelationID: consumer, Actor: audit.ActorInput{Kind: audit.ActorAnonymous}, Subject: identity.SecurityAuthenticationAttempt, SubjectID: string(consumer)}}
		ordinary, err := admission.Evaluation.Evaluate(ctx, evaluate)
		if err != nil || ordinary.Decision.Action != risk.Deny {
			t.Fatal("selected native signin risk accepted generic CAPTCHA source", err)
		}
		selected, err := admission.Evaluation.EvaluateSigninWithCaptcha(ctx, evaluate, flow, func(context.Context, risk.Context) (risk.CaptchaEvidenceUse, error) { return use, nil })
		if err != nil || selected.Decision.Action != risk.Allow || verifications.Load() != 1 || fallbackReads.Load() != 0 {
			t.Fatal("genuine native CAPTCHA use did not satisfy selected risk admission", err)
		}
		signinCaptchaAssertFlow(t, ctx, pool, request, "issued")
		if after := signinCaptchaEffectCounts(t, ctx, pool); after[0] != before[0] || after[1] != before[1] {
			t.Fatal("CAPTCHA risk admission created a password proof or session")
		}
		var evidence int
		if err := pool.Raw().QueryRow(ctx, `SELECT count(*) FROM signup_captcha_risk.captcha_issued_evidence WHERE tenant_id=$1 AND anonymous_flow_id=$2 AND state='issued' AND consumer_command_id IS NULL`, string(request.TenantID), string(request.PreAuthID)).Scan(&evidence); err != nil || evidence != 1 {
			t.Fatal("risk decision consumed or replaced original native CAPTCHA evidence", err)
		}
	})
}

func signinCaptchaRiskOwnerFixture(t *testing.T, ctx context.Context, pool *database.Pool, request password.SigninRequest) (SigninCaptchaConfig, risk.AuthenticationAdmissionCustodyConfig, *atomic.Int32, *atomic.Int32) {
	t.Helper()
	base := signupCaptchaRuntimePolicy(t, false)
	action := risk.Action(request.Caller.Request.Action)
	selectCaptcha := base.WithPasswordSigninCaptcha
	switch action {
	case "identity.password.signin":
	case "identity.phone.password-signin":
		selectCaptcha = base.WithPhonePasswordSigninCaptcha
	case "identity.username.signin":
		selectCaptcha = base.WithUsernamePasswordSigninCaptcha
	default:
		t.Fatal("unsupported signin CAPTCHA fixture action")
	}
	policy, err := selectCaptcha()
	if err != nil {
		t.Fatal(err)
	}
	// Reuse the existing native risk fixture's schema and admission owner;
	// its fixture names do not select signup or change this exact action.
	for _, source := range []migrations.Source{
		riskpostgres.MigrationSource{Schema: "signup_captcha_risk", Version: 40},
		riskpostgres.CaptchaMigrationSource{Schema: "signup_captcha_risk", Version: 41},
		riskpostgres.CaptchaScopeMigrationSource{Schema: "signup_captcha_risk", Version: 42},
		riskpostgres.CaptchaUseMigrationSource{Schema: "signup_captcha_risk", Version: 43},
		riskpostgres.DurableCounterMigrationSource{Schema: "signup_captcha_risk", Version: 44},
	} {
		history, err := source.Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, migration := range history {
			if _, err := pool.Raw().Exec(ctx, migration.UpSQL()); err != nil {
				t.Fatal("signin CAPTCHA risk fixture migration", err)
			}
		}
	}
	issuer := signupCaptchaConfigFixture(t, func() {}).Issuer
	replayKey, err := risk.NewCaptchaReplayKey(1, bytes.Repeat([]byte{21}, 32))
	if err != nil {
		t.Fatal(err)
	}
	issuer.Replay, err = risk.NewCaptchaReplayPolicy(risk.CaptchaReplayPolicyConfig{Policy: policy, Provider: "turnstile", Site: "signin-site", APIProfile: "siteverify/v0", ConfigurationVersion: "signin-v1", MaxTokenBytes: 8192, Keys: []risk.CaptchaReplayKey{replayKey}})
	if err != nil {
		t.Fatal(err)
	}
	issuer.Clock = time.Now
	issuer.Capabilities.Action, issuer.ExpectedAction = true, "signin"
	var verifications, fallbackReads atomic.Int32
	issuer.Verify = func(call context.Context, input risk.CaptchaVerificationRequest) (risk.CaptchaObservation, error) {
		verifications.Add(1)
		flow, err := input.Flow.Bindings()
		_, bounded := call.Deadline()
		if err != nil || !bounded || call.Err() != nil || flow.Operation != action || flow.Kind != risk.FlowPreAuth || flow.Tenant != string(request.TenantID) || flow.PreAuthTransaction != string(request.PreAuthID) || flow.AnonymousFlow != string(request.PreAuthID) || flow.ChallengeID != string(request.PreAuthID) || flow.Subject != "" || flow.Session != "" || flow.Actor != "" || !bytes.Equal(input.Token, []byte("synthetic-native-signin-captcha-response")) {
			return risk.CaptchaObservation{}, risk.ErrInvalidEvidenceRequest
		}
		now := time.Now().UTC()
		return risk.CaptchaObservation{Flow: input.Flow, CommandID: input.CommandID, Provider: "turnstile", Site: "signin-site", APIProfile: "siteverify/v0", ConfigurationVersion: "signin-v1", API: "siteverify", Version: "v0", Tier: "free", Outcome: risk.CaptchaSolved, Hostname: risk.CaptchaString{Available: true, Value: "identity.test"}, Origin: risk.CaptchaString{Available: true, Value: "https://identity.test"}, Action: risk.CaptchaString{Available: true, Value: "signin"}, ScoreAvailable: true, Score: 0.9, ObservedAt: now, ExpiresAt: now.Add(time.Minute)}, nil
	}
	custody, err := risk.NewCaptchaEvidenceCustody(issuer)
	if err != nil {
		t.Fatal(err)
	}
	repository, err := riskpostgres.NewRepository(riskpostgres.Config{Schema: "signup_captcha_risk", PolicyVersion: 3, EvidenceKeys: issuer.Keys, EnvelopeKeys: map[string][]byte{"current": bytes.Repeat([]byte{24}, 32)}, CurrentEnvelopeKey: "current", CaptchaCustody: []risk.CaptchaEvidenceCustody{custody}, RetainCaptchaOriginal: true})
	if err != nil {
		t.Fatal(err)
	}
	admission := signupCaptchaRuntimeAdmission(t, pool, policy, issuer.Keys, &fallbackReads)
	return SigninCaptchaConfig{ConfigurationID: "signin-captcha-v1", Repository: repository, Issuer: issuer}, admission, &verifications, &fallbackReads
}

func signinCaptchaIssueUseFixture(t *testing.T, ctx context.Context, pool *database.Pool, config SigninConfig, repository *riskpostgres.Repository, issuerConfig risk.CaptchaEvidenceIssuerConfig, request password.SigninRequest, flow risk.FlowContext, consumer identity.CommandID) risk.CaptchaEvidenceUse {
	t.Helper()
	input, err := flow.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	audits, err := auditpg.NewIdentityContributor(auditpg.Config{})
	if err != nil {
		t.Fatal(err)
	}
	lifecycle, err := lifecyclepg.NewContributor()
	if err != nil {
		t.Fatal(err)
	}
	caller := request.Caller.Clone()
	caller.Request.Action = authorization.Action(riskpostgres.CaptchaIssueOperation(identity.FeatureSubjectAnonymousFlow).OperationID)
	caller.Request.Resource = authorization.Resource{Type: "identity.anonymous-flow", ID: authorization.ResourceID(request.PreAuthID)}
	executor, err := riskpostgres.NewCaptchaExecutor(riskpostgres.CaptchaExecutorConfig{Executor: riskpostgres.ExecutorConfig{Pool: pool, Repository: repository, Audit: audits, Lifecycle: lifecycle, Coordinator: config.Coordinator, Caller: caller, PolicyID: config.PolicyID, RetentionPolicyVersion: 1}, Flow: input})
	if err != nil {
		t.Fatal("native signin CAPTCHA issuer composition", err)
	}
	issuerConfig.Executor = executor
	issuer, err := risk.NewCaptchaEvidenceIssuer(issuerConfig)
	if err != nil {
		t.Fatal(err)
	}
	issuance, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	token := []byte("synthetic-native-signin-captcha-response")
	defer clear(token)
	intent, err := issuer.Prepare(risk.CaptchaEvidenceRequest{CommandID: string(issuance), Flow: flow}, token)
	if err != nil {
		t.Fatal(err)
	}
	issued, err := issuer.Issue(ctx, intent, token)
	if err != nil || issued.Outcome != risk.EvidenceCommitted {
		t.Fatal("native signin CAPTCHA issuance did not commit", err)
	}
	use, err := issuer.PrepareUse(ctx, intent, risk.CaptchaEvidenceUseRequest{CommandID: string(consumer), Actor: string(request.Caller.Request.Subject.ID), Flow: flow, Reference: issued.Evidence.Reference})
	if err != nil {
		t.Fatal("native signin CAPTCHA original-use resolution", err)
	}
	return use
}

// This is the ordinary native baseline for the separately selected CAPTCHA
// journey. It deliberately does not claim CAPTCHA verification or consumption.
// The outer fixture supplies real password, pre-auth, session, audit and outbox
// owners; only its existing external risk boundary remains a deliberate double.
func TestNativeSigninCaptchaOriginalFlowIntegration(t *testing.T) {
	testNativeSigninPhaseIntegration(t, "signin captcha original flow", func(t *testing.T, ctx context.Context, pool *database.Pool, _ *SignupService, signup SignupConfig, _ *keyring.Provider, _ func(string, byte) password.SignupRequest) {
		service, config := signinCaptchaServiceFixture(t, pool, signup)
		for _, mode := range []string{"ordinary", "wrong-password", "rollback-after-effects"} {
			t.Run(mode, func(t *testing.T) {
				request := signinCaptchaRequestFixture(t, ctx, pool, config)
				before := signinCaptchaEffectCounts(t, ctx, pool)
				if mode == "wrong-password" {
					wrong := request
					var err error
					wrong.Password, err = primitive.NewSecret([]byte("synthetic-wrong-password"))
					if err != nil {
						t.Fatal(err)
					}
					t.Cleanup(wrong.Password.Destroy)
					result, err := service.Signin(ctx, wrong)
					if err != nil || result.Validate() != nil {
						t.Fatal("wrong password lost its neutral rejection", err)
					}
					signinCaptchaAssertNoSecrets(t, result)
					signinCaptchaAssertFlow(t, ctx, pool, request, "issued")
					if actual := signinCaptchaEffectCounts(t, ctx, pool); actual != before {
						t.Fatal("wrong password persisted authentication effects")
					}
				}
				if mode == "rollback-after-effects" {
					probe := &signinPolicyTransactionProbe{t: t, before: before, denyAt: 2}
					selected := config
					selected.SigninPolicy = probe
					denying, err := NewSigninService(pool, selected)
					if err != nil {
						t.Fatal("native final-denial composition", err)
					}
					result, err := denying.Signin(ctx, request)
					if !signinPostCredentialDenied(result, err) || probe.calls != 2 {
						t.Fatal("final policy did not reject staged native effects", err)
					}
					signinCaptchaAssertNoSecrets(t, result)
					signinCaptchaAssertFlow(t, ctx, pool, request, "issued")
					if actual := signinCaptchaEffectCounts(t, ctx, pool); actual != before {
						t.Fatal("final denial retained session, proof or lifecycle effects")
					}
				}
				result, err := service.Signin(ctx, request)
				if err != nil || result.Validate() != nil || result.State != auth.SignInStateAuthenticated || result.Issuance.CommitOutcome != identity.CommitOutcomeCommitted || result.Issuance.Replayed {
					t.Fatal("original browser flow did not produce native password signin", err)
				}
				signinCaptchaAssertFlow(t, ctx, pool, request, "consumed")
				signinCaptchaAssertCurrentSession(t, ctx, service, request, result)
				want := before
				for i := range want {
					want[i]++
				}
				if actual := signinCaptchaEffectCounts(t, ctx, pool); actual != want {
					t.Fatal("original signin did not persist exactly one native effect set")
				}
				duplicate, err := service.Signin(ctx, request)
				if !signinPostCredentialDenied(duplicate, err) {
					t.Fatal("consumed original browser flow admitted duplicate signin")
				}
				signinCaptchaAssertNoSecrets(t, duplicate)
				restarted, err := NewSigninService(pool, config)
				if err != nil {
					t.Fatal(err)
				}
				history, err := restarted.RecoverSignin(ctx, password.SigninRecoveryRequest{Recovery: result.Recovery, Cookie: request.Cookie, Caller: request.Caller, Origin: request.Origin, Network: request.Network, Device: request.Device})
				if err != nil || history.Validate() != nil || history.State != auth.SignInStateAuthenticated || history.SessionID != result.SessionID || history.Recovery != result.Recovery || !history.Issuance.Replayed || history.Issuance.CommitOutcome != identity.CommitOutcomeCommitted || history.Issuance.Session != (session.Session{}) || history.Issuance.Token != (session.Token{}) || history.CSRFToken != (session.CSRFToken{}) || history.Issuance.Cookie.Name != "" {
					t.Fatal("native recovery changed original history or redelivered secrets", err)
				}
				if actual := signinCaptchaEffectCounts(t, ctx, pool); actual != want {
					t.Fatal("duplicate or recovery repeated native authentication effects")
				}
			})
		}
	})
}

func signinCaptchaServiceFixture(t *testing.T, pool *database.Pool, signup SignupConfig) (*SigninService, SigninConfig) {
	t.Helper()
	profile := sessionpg.IdentifierAdmissionConfig{GlobalAuthorityID: "signin-deployment", PolicyNamespace: "users", Audience: "backend", AuthenticationMethod: "password", CredentialKind: identity.CredentialPassword, CredentialOwner: "identity/password"}
	return publicSigninFixture(t, pool, signup.Repository.HashPolicy, signup.Screening.Primitive, signup.Screening.DummyHash, signup.Session, profile)
}

func signinCaptchaRequestFixture(t *testing.T, ctx context.Context, pool *database.Pool, config SigninConfig) password.SigninRequest {
	t.Helper()
	r, _, _, _ := nativeSigninFlow(t)
	r.TenantID, r.Caller.Request.Tenant, r.Caller.Request.Subject.ID = signinTestTenant, signinTestTenant, signinTestActor
	r.Identifier, r.Device = "person@EXAMPLE.test", "synthetic-device"
	var err error
	r.PreAuthID, err = identity.NewPreAuthTransactionID()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	binding := session.PreAuthBinding{ID: r.PreAuthID, Intent: session.PreAuthIntent{TenantID: r.TenantID, Action: "identity.password.signin", Origin: r.Origin, CallbackURL: r.CallbackURL, Nonce: [32]byte{2}, Remember: r.Remember, PolicyID: config.PolicyID, PolicyVersion: uint64(config.Coordinator.AdmissionPolicy.PolicyVersion)}, IssuedAt: now, ExpiresAt: now.Add(5 * time.Minute)}
	token, err := session.ParseToken(r.Cookie.Token())
	if err != nil {
		t.Fatal(err)
	}
	digest, err := token.PreAuthDigest(config.FlowKeys[0], binding)
	if err != nil {
		t.Fatal(err)
	}
	flow, err := session.NewPreAuthTransaction(session.PreAuthTransactionSpec{Binding: binding, Cookie: digest, Version: 1})
	if err != nil {
		t.Fatal(err)
	}
	if err := sessionpg.InsertPreAuth(ctx, signinTestTx{pool}, config.Session, flow); err != nil {
		t.Fatal("original signin browser flow fixture", err)
	}
	return r
}

func signinCaptchaEffectCounts(t *testing.T, ctx context.Context, pool *database.Pool) [3]int64 {
	t.Helper()
	var effects [3]int64
	if err := pool.Raw().QueryRow(ctx, signinPolicyEffectCounts).Scan(&effects[0], &effects[1], &effects[2]); err != nil {
		t.Fatal("native signin effect inspection", err)
	}
	return effects
}

func signinCaptchaAssertFlow(t *testing.T, ctx context.Context, pool *database.Pool, r password.SigninRequest, want string) {
	t.Helper()
	var state string
	if err := pool.Raw().QueryRow(ctx, `SELECT state FROM signin_sessions.preauth_transactions WHERE tenant_id=$1 AND flow_id=$2`, string(r.TenantID), string(r.PreAuthID)).Scan(&state); err != nil || state != want {
		t.Fatalf("original pre-auth state %q, want %q: %v", state, want, err)
	}
}

func signinCaptchaAssertNoSecrets(t *testing.T, result password.SigninResult) {
	t.Helper()
	if result.State == auth.SignInStateAuthenticated || result.Issuance.CommitOutcome == identity.CommitOutcomeCommitted || result.Issuance.Token != (session.Token{}) || result.CSRFToken != (session.CSRFToken{}) || result.Issuance.Cookie.Name != "" {
		t.Fatal("denied native signin delivered authentication or secrets")
	}
}

func signinCaptchaAssertCurrentSession(t *testing.T, ctx context.Context, service *SigninService, r password.SigninRequest, result password.SigninResult) {
	t.Helper()
	spec, err := result.Issuance.Session.Bindings()
	if err != nil || spec.TenantID != r.TenantID || spec.UserID != signinTestUser || spec.SessionID != result.SessionID || spec.Remember != r.Remember || spec.Authentication.Proof.Method != "password" || spec.Authentication.Proof.Assurance != auth.AssuranceSingleFactor || spec.Authentication.CredentialVersion != 7 {
		t.Fatal("native session lost original selected password authority", err)
	}
	stored, err := service.sessions.Lookup(ctx, r.TenantID, spec.Lookup)
	actual, bindingErr := stored.Session.Bindings()
	if err != nil || bindingErr != nil {
		t.Fatal("persisted native session differs from committed password session", err)
	}
	actualAuthority, authorityErr := actual.Authority.Bindings()
	wantAuthority, wantAuthorityErr := spec.Authority.Bindings()
	actualCSRF, csrfErr := stored.Session.CSRFState().Bindings()
	wantCSRF, wantCSRFErr := result.Issuance.Session.CSRFState().Bindings()
	if authorityErr != nil || wantAuthorityErr != nil || actualAuthority != wantAuthority || csrfErr != nil || wantCSRFErr != nil || actualCSRF != wantCSRF {
		t.Fatal("persisted native authority or synchronizer metadata differs from committed session")
	}
	// The native codec stores UTC times and reconstructs owned authority/CSRF
	// values. Compare their complete projections, not private pointer identity.
	actual.Authority = spec.Authority
	canonical := func(s session.SessionSpec) session.SessionSpec {
		s.Authentication.Proof.IssuedAt = s.Authentication.Proof.IssuedAt.UTC()
		s.Authentication.Proof.ExpiresAt = s.Authentication.Proof.ExpiresAt.UTC()
		s.Authentication.AnonymousAt = s.Authentication.AnonymousAt.UTC()
		s.IssuedAt, s.LastActivityAt = s.IssuedAt.UTC(), s.LastActivityAt.UTC()
		return s
	}
	if canonical(actual) != canonical(spec) {
		t.Fatal("persisted native session metadata differs from committed password session")
	}
	var encoded string
	if err := service.pool.Raw().QueryRow(ctx, `SELECT encoded_hash FROM identity_password.credentials WHERE tenant_id=$1 AND user_id=$2 AND credential_id='password' AND version=7`, string(r.TenantID), signinTestUser).Scan(&encoded); err != nil {
		t.Fatal("current native credential inspection", err)
	}
	if err := r.Password.Use(func(raw []byte) error {
		comparison, err := service.c.Verifier.Primitive.Verify(ctx, raw, encoded)
		if err != nil || !comparison.Match() || comparison.NeedsRehash() {
			t.Fatal("current native password material no longer verifies", err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	wire, err := result.Issuance.Token.Reveal()
	if err != nil || wire == "" {
		t.Fatal("committed native signin withheld original token", err)
	}
	token, err := session.ParseToken(wire)
	if err != nil {
		t.Fatal("committed native signin delivered malformed token", err)
	}
	digest, err := token.Digest(service.c.Issuance.LookupKey, string(r.TenantID))
	if err != nil || digest != spec.Lookup {
		t.Fatal("delivered native token does not select committed session", err)
	}
	if _, err := result.Issuance.Token.Reveal(); err == nil {
		t.Fatal("committed native signin delivered the original token twice")
	}
	if _, err := result.CSRFToken.Reveal(); err != nil {
		t.Fatal("committed native signin withheld original synchronizer", err)
	}
}
