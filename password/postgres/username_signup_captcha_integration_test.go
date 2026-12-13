//go:build integration

package passwordpostgres

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/delivery"
	deliverypg "github.com/faustbrian/go-identity/delivery/postgres"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	password "github.com/faustbrian/go-identity/password"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/risk"
	riskpg "github.com/faustbrian/go-identity/risk/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	primitive "github.com/faustbrian/go-password/v2"
	database "github.com/faustbrian/go-postgres"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
)

// The provider callback supplies synthetic normalized observations only. The
// original keyed signup, risk custody, credential, email proof and delivery all
// use their native owners in the fixture's isolated PostgreSQL database.
func TestNativeUsernameSignupCaptchaIntegration(t *testing.T) {
	for _, mode := range []string{"ordinary-default", "ordinary-token", "selected", "provider-rejected", "hostname-mismatch", "provider-unavailable"} {
		t.Run(mode, func(t *testing.T) {
			testNativeSigninPhaseIntegration(t, "username signup", func(t *testing.T, ctx context.Context, pool *database.Pool, ordinary *SignupService, c SignupConfig, keys *keyring.Provider, fresh func(string, byte) password.SignupRequest) {
				usernameSignupCaptchaInstall(t, ctx, pool)
				request := fresh("username-captcha-signup@example.test", 'J')
				if mode == "ordinary-default" {
					result, err := ordinary.Signup(ctx, request)
					usernameSignupCaptchaAssertNeutral(t, result, err, false)
					usernameSignupCaptchaAssertRegistration(t, ctx, pool, request, result)
					return
				}
				request.CaptchaToken = []byte("synthetic-username-signup-captcha-response")
				defer clear(request.CaptchaToken)
				before := usernameSignupCaptchaReadEffects(t, ctx, pool)
				if mode == "ordinary-token" {
					result, err := ordinary.Signup(ctx, request)
					if !errors.Is(err, password.ErrPasswordWork) || result.Outcome == identity.CommitOutcomeCommitted || usernameSignupCaptchaReadEffects(t, ctx, pool) != before {
						t.Fatal("ordinary username signup accepted an unselected CAPTCHA token", err)
					}
					return
				}

				var verifications, fallbackReads, screens, hashes atomic.Int32
				var issuanceCommand string
				c.Captcha = usernameSignupCaptchaProfile(t, pool, before, request, mode, &verifications, &issuanceCommand)
				policy, err := signupCaptchaRuntimePolicy(t, false).WithUsernameSignupCaptcha()
				if err != nil {
					t.Fatal("select original username CAPTCHA policy", err)
				}
				c.Risk = signupCaptchaRuntimeAdmission(t, pool, policy, c.Captcha.Issuer.Keys, &fallbackReads)
				c.Screening.Policy, err = signupScreeningPolicy(t).WithUsernameSignupCaptcha()
				if err != nil {
					t.Fatal("select username CAPTCHA and HIBP screening", err)
				}
				collect := c.Screening.Collect
				c.Screening.Collect = func(ctx context.Context, scope risk.Context, candidate primitive.Secret) ([]risk.Signal, error) {
					if verifications.Load() != 1 || scope.Operation != "identity.username.signup" {
						return nil, password.ErrPasswordWork
					}
					screens.Add(1)
					return collect(ctx, scope, candidate)
				}
				c.Screening.Primitive, err = primitive.New(c.Repository.HashPolicy, primitive.WithObserver(signupHashObservation(func(event primitive.Observation) {
					if event.Operation == primitive.OperationHash {
						if verifications.Load() != 1 || screens.Load() != 1 {
							t.Error("username password hashing preceded verified CAPTCHA and HIBP")
						}
						hashes.Add(1)
					}
				})))
				if err != nil {
					t.Fatal("observed native password primitive", err)
				}
				service, err := NewSignupService(pool, c, keys)
				if err != nil {
					t.Fatal("selected native username CAPTCHA composition", err)
				}
				if mode == "selected" {
					unselectedScreening := c
					unselectedScreening.Screening.Policy = signupScreeningPolicy(t)
					if _, err := NewSignupService(pool, unselectedScreening, keys); !errors.Is(err, password.ErrPasswordWork) {
						t.Fatal("CAPTCHA accepted a screening policy without explicit username selection", err)
					}
					missing := request
					missing.CaptchaToken = nil
					result, err := service.Signup(ctx, missing)
					if !errors.Is(err, password.ErrPasswordWork) || result.Outcome == identity.CommitOutcomeCommitted || usernameSignupCaptchaReadEffects(t, ctx, pool) != before || verifications.Load() != 0 || screens.Load() != 0 || hashes.Load() != 0 {
						t.Fatal("selected username signup without proof performed work", err)
					}
					unauthorized := request
					unauthorized.Caller = request.Caller.Clone()
					unauthorized.Caller.Request.Action = "identity.password.signup"
					result, err = service.Signup(ctx, unauthorized)
					if err == nil || result.Outcome == identity.CommitOutcomeCommitted || usernameSignupCaptchaReadEffects(t, ctx, pool) != before || verifications.Load() != 0 || screens.Load() != 0 || hashes.Load() != 0 {
						t.Fatal("foreign operation reached username provider or signup effects", err)
					}
				}

				result, err := service.Signup(ctx, request)
				if mode != "selected" {
					if err == nil || result.Outcome == identity.CommitOutcomeCommitted || verifications.Load() != 1 || screens.Load() != 0 || hashes.Load() != 0 || fallbackReads.Load() != 0 {
						t.Fatal("unsolved or unavailable username CAPTCHA reached password work", err)
					}
					after := usernameSignupCaptchaReadEffects(t, ctx, pool)
					if after != before {
						t.Fatal("unsolved or unavailable username CAPTCHA created registration, evidence or session effects")
					}
					if mode == "provider-unavailable" {
						var unknown identity.UnknownCommitError
						if !errors.As(err, &unknown) || result.Outcome != identity.CommitOutcomeUnknown {
							t.Fatal("unavailable username provider lost original started generation", err)
						}
						restarted, err := NewSignupService(pool, c, keys)
						if err != nil {
							t.Fatal(err)
						}
						again, _ := restarted.Signup(ctx, request)
						if again.Outcome == identity.CommitOutcomeCommitted || again.Recovery != result.Recovery || verifications.Load() != 1 || usernameSignupCaptchaReadEffects(t, ctx, pool) != after {
							t.Fatal("uncertain username retry repeated provider or changed original custody")
						}
					}
					return
				}

				usernameSignupCaptchaAssertNeutral(t, result, err, false)
				usernameSignupCaptchaAssertRegistration(t, ctx, pool, request, result)
				usernameSignupCaptchaAssertEvidence(t, ctx, pool, request, result, issuanceCommand)
				if verifications.Load() != 1 || fallbackReads.Load() != 0 || screens.Load() != 1 || hashes.Load() != 1 {
					t.Fatal("username signup did not use exactly one verified proof, screen and hash")
				}
				after := usernameSignupCaptchaReadEffects(t, ctx, pool)
				want := before
				want.users++
				want.identifiers += 2
				want.passwords++
				want.registrations++
				want.grants++
				want.deliveries++
				want.evidence++
				if after != want {
					t.Fatal("username CAPTCHA signup did not commit exactly one registration without a session")
				}
				restarted, err := NewSignupService(pool, c, keys)
				if err != nil {
					t.Fatal("restart selected username signup owner", err)
				}
				again, err := restarted.Signup(ctx, request)
				usernameSignupCaptchaAssertNeutral(t, again, err, true)
				if again.Recovery != result.Recovery || usernameSignupCaptchaReadEffects(t, ctx, pool) != after || verifications.Load() != 1 || screens.Load() != 1 || hashes.Load() != 1 {
					t.Fatal("exact original username retry repeated provider, hash or effects")
				}
				for _, change := range []func(*password.SignupRequest){
					func(r *password.SignupRequest) { r.Username = "STRASSE" },
					func(r *password.SignupRequest) { r.CaptchaToken = []byte("synthetic-changed-username-signup-token") },
				} {
					changed := request
					change(&changed)
					_, err := restarted.Signup(ctx, changed)
					var conflict identity.ConflictError
					if !errors.As(err, &conflict) {
						t.Fatal("same original key admitted changed username or CAPTCHA input", err)
					}
				}
				if usernameSignupCaptchaReadEffects(t, ctx, pool) != after || verifications.Load() != 1 || screens.Load() != 1 || hashes.Load() != 1 {
					t.Fatal("conflicting keyed input repeated protected work")
				}
				query, _, err := result.Recovery.Bindings()
				if err != nil {
					t.Fatal(err)
				}
				usernameSignupCaptchaVerifyOriginal(t, ctx, pool, restarted, c, keys, request, query.CommandID)
				if verifications.Load() != 1 || screens.Load() != 1 || hashes.Load() != 1 {
					t.Fatal("original email verification repeated signup provider or password work")
				}
			})
		})
	}
}

func usernameSignupCaptchaInstall(t *testing.T, ctx context.Context, pool *database.Pool) {
	t.Helper()
	base := kernel.AdmissionPreparationMigrationSource{Base: kernel.PreparationMigrationSource{Base: kernel.MigrationSource{}, Version: 21}, Version: 22}
	for index, source := range []migrations.Source{
		kernel.UsernameRegistrationMigrationSource{Base: kernel.EmailVerificationMigrationSource{Base: kernel.IdentifierNormalizationMigrationSource{Base: kernel.MigrationSource{}, Version: 27}, Version: 28}, Version: 29},
		mfapg.UsernameSignupMigrationSource{Base: mfapg.MigrationSource{Version: 1}, Version: 2},
		kernel.CounterPreparationMigrationSource{Base: base, Version: 23},
		riskpg.MigrationSource{Schema: "signup_captcha_risk", Version: 40},
		riskpg.CaptchaMigrationSource{Schema: "signup_captcha_risk", Version: 41},
		riskpg.CaptchaScopeMigrationSource{Schema: "signup_captcha_risk", Version: 42},
		riskpg.CaptchaUseMigrationSource{Schema: "signup_captcha_risk", Version: 43},
		riskpg.DurableCounterMigrationSource{Schema: "signup_captcha_risk", Version: 44},
	} {
		history, err := source.Load(ctx)
		if err != nil {
			t.Fatal("existing username CAPTCHA history", err)
		}
		for _, migration := range history {
			if index == 0 && migration.Version() >= 27 || index == 1 && migration.Version() == 2 || index == 2 && migration.Version() == 23 || index >= 3 {
				if _, err := pool.Raw().Exec(ctx, migration.UpSQL()); err != nil {
					t.Fatal("install existing username CAPTCHA history", err)
				}
			}
		}
	}
}

func usernameSignupCaptchaProfile(t *testing.T, pool *database.Pool, before usernameSignupCaptchaEffects, request password.SignupRequest, mode string, verifications *atomic.Int32, issuanceCommand *string) *SignupCaptchaConfig {
	t.Helper()
	policy, err := signupCaptchaRuntimePolicy(t, false).WithUsernameSignupCaptcha()
	if err != nil {
		t.Fatal(err)
	}
	replayKey, err := risk.NewCaptchaReplayKey(1, bytes.Repeat([]byte{121}, 32))
	if err != nil {
		t.Fatal(err)
	}
	replay, err := risk.NewCaptchaReplayPolicy(risk.CaptchaReplayPolicyConfig{Policy: policy, Provider: "turnstile", Site: "username-signup-site", APIProfile: "siteverify/v0", ConfigurationVersion: "username-signup-v1", MaxTokenBytes: 8192, Keys: []risk.CaptchaReplayKey{replayKey}})
	if err != nil {
		t.Fatal(err)
	}
	evidenceKey, err := risk.NewEvidenceKey(1, bytes.Repeat([]byte{122}, 32), bytes.Repeat([]byte{123}, 32))
	if err != nil {
		t.Fatal(err)
	}
	threshold := 0.5
	issuer := risk.CaptchaEvidenceIssuerConfig{Replay: replay, API: "siteverify", Version: "v0", Tier: "free", Capabilities: risk.CaptchaCapabilities{Hostname: true, Origin: true, Score: true}, Hostnames: []string{"identity.test"}, Origins: []string{"https://identity.test"}, ScoreThreshold: &threshold, Lifetime: time.Minute, Timeout: time.Second, Keys: []risk.EvidenceKey{evidenceKey}, Clock: time.Now}
	issuer.Verify = func(ctx context.Context, input risk.CaptchaVerificationRequest) (risk.CaptchaObservation, error) {
		verifications.Add(1)
		if usernameSignupCaptchaReadEffects(t, ctx, pool) != before {
			t.Error("username registration effects preceded the provider observation")
			return risk.CaptchaObservation{}, risk.ErrInvalidEvidenceRequest
		}
		flow, err := input.Flow.Bindings()
		_, bounded := ctx.Deadline()
		if err != nil || !bounded || ctx.Err() != nil || !bytes.Equal(input.Token, request.CaptchaToken) || flow.Kind != risk.FlowPreAuth || flow.Tenant != string(request.TenantID) || flow.Operation != "identity.username.signup" || flow.AnonymousFlow != string(request.PreAuthID) || flow.PreAuthTransaction != string(request.PreAuthID) || flow.ChallengeID != string(request.PreAuthID) || flow.RequestFingerprint == "" || flow.Subject != "" || flow.Session != "" || flow.Actor != "" {
			return risk.CaptchaObservation{}, risk.ErrInvalidEvidenceRequest
		}
		*issuanceCommand = input.CommandID
		if mode == "provider-unavailable" {
			return risk.CaptchaObservation{}, risk.ErrEvidenceUnavailable
		}
		now := time.Now().UTC()
		observation := risk.CaptchaObservation{Flow: input.Flow, CommandID: input.CommandID, Provider: "turnstile", Site: "username-signup-site", APIProfile: "siteverify/v0", ConfigurationVersion: "username-signup-v1", API: "siteverify", Version: "v0", Tier: "free", Outcome: risk.CaptchaSolved, Hostname: risk.CaptchaString{Available: true, Value: "identity.test"}, Origin: risk.CaptchaString{Available: true, Value: "https://identity.test"}, ScoreAvailable: true, Score: 0.9, ObservedAt: now, ExpiresAt: now.Add(time.Minute)}
		if mode == "provider-rejected" {
			observation.Outcome = risk.CaptchaRejected
		}
		if mode == "hostname-mismatch" {
			observation.Hostname.Value = "foreign.example.test"
		}
		return observation, nil
	}
	custody, err := risk.NewCaptchaEvidenceCustody(issuer)
	if err != nil {
		t.Fatal(err)
	}
	repository, err := riskpg.NewRepository(riskpg.Config{Schema: "signup_captcha_risk", PolicyVersion: 3, EvidenceKeys: issuer.Keys, EnvelopeKeys: map[string][]byte{"current": bytes.Repeat([]byte{124}, 32)}, CurrentEnvelopeKey: "current", CaptchaCustody: []risk.CaptchaEvidenceCustody{custody}, RetainCaptchaOriginal: true})
	if err != nil {
		t.Fatal(err)
	}
	return &SignupCaptchaConfig{ConfigurationID: "username-signup-captcha-" + mode + "-v1", Repository: repository, Issuer: issuer}
}

type usernameSignupCaptchaEffects struct {
	users, identifiers, passwords, registrations, grants, deliveries, evidence, sessions int
}

func usernameSignupCaptchaReadEffects(t *testing.T, ctx context.Context, pool *database.Pool) usernameSignupCaptchaEffects {
	t.Helper()
	var got usernameSignupCaptchaEffects
	if err := pool.Raw().QueryRow(ctx, `SELECT
 (SELECT count(*) FROM identity.users),
 (SELECT count(*) FROM identity.identifiers),
 (SELECT count(*) FROM identity_password.credentials),
 (SELECT count(*) FROM identity.registration_bindings),
 (SELECT count(*) FROM public.capability_identity_one_use),
 (SELECT count(*) FROM identity.delivery_intents),
 (SELECT count(*) FROM signup_captcha_risk.captcha_issued_evidence),
 (SELECT count(*) FROM signin_sessions.sessions)`).Scan(&got.users, &got.identifiers, &got.passwords, &got.registrations, &got.grants, &got.deliveries, &got.evidence, &got.sessions); err != nil {
		t.Fatal("native username CAPTCHA effects", err)
	}
	return got
}

func usernameSignupCaptchaAssertNeutral(t *testing.T, result password.SignupResult, err error, replayed bool) {
	t.Helper()
	if err != nil || result.Validate() != nil || result.Outcome != identity.CommitOutcomeCommitted || result.Replayed != replayed || !result.VerificationRequired || result.SubjectID != "" || result.SessionID != "" {
		t.Fatal("username signup lost its neutral verification-required outcome", err)
	}
	query, _, err := result.Recovery.Bindings()
	if err != nil || query.OperationID != "identity.username.signup" {
		t.Fatal("username signup relabeled its original recovery", err)
	}
}

func usernameSignupCaptchaAssertRegistration(t *testing.T, ctx context.Context, pool *database.Pool, request password.SignupRequest, result password.SignupResult) {
	t.Helper()
	query, flow, err := result.Recovery.Bindings()
	if err != nil || query.TenantID != request.TenantID || query.AnonymousFlowID != string(request.PreAuthID) || flow != request.PreAuthID || query.ActorID != identity.ActorID(request.Caller.Request.Subject.ID) || query.ActorKind != request.Caller.Request.Subject.Kind {
		t.Fatal("registration recovery replaced the original tenant, browser or caller", err)
	}
	var consumed int
	if err := pool.Raw().QueryRow(ctx, `SELECT count(*) FROM signin_sessions.preauth_transactions WHERE tenant_id=$1 AND flow_id=$2 AND state='consumed' AND command_id=$3`, string(request.TenantID), string(request.PreAuthID), base64Command(t, result.Recovery)).Scan(&consumed); err != nil || consumed != 1 {
		t.Fatal("username registration did not consume its exact original pre-auth flow", err)
	}
	var canonical, display, profile, purpose, address string
	var version uint32
	var names, passwords, messages, factors int
	if err := pool.Raw().QueryRow(ctx, `SELECT u.canonical_value,u.display_value,u.normalization_profile,u.normalization_version::bigint,r.purpose,e.canonical_value,
 (SELECT count(*) FROM identity.identifiers WHERE tenant_id=r.tenant_id AND user_id=r.user_id),
 (SELECT count(*) FROM identity_password.credentials WHERE tenant_id=r.tenant_id AND user_id=r.user_id),
 (SELECT count(*) FROM identity.delivery_intents WHERE command_id=r.command_id),
 (SELECT count(*) FROM identity_mfa.factor_authorities WHERE tenant_id=r.tenant_id AND user_id=r.user_id AND active_factors=0 AND initialized_purpose=r.purpose)
 FROM identity.registration_bindings r
 JOIN identity.identifiers u ON u.tenant_id=r.tenant_id AND u.user_id=r.user_id AND u.kind='username'
 JOIN identity.identifiers e ON e.tenant_id=r.tenant_id AND e.user_id=r.user_id AND e.kind='email' AND NOT e.verified
 WHERE r.command_id=$1`, base64Command(t, result.Recovery)).Scan(&canonical, &display, &profile, &version, &purpose, &address, &names, &passwords, &messages, &factors); err != nil || canonical != "strasse" || display != "Straße" || profile != "identity.username.latin-v1" || version != 1 || purpose != "identity.username.signup" || address != string(request.Email) || names != 2 || passwords != 1 || messages != 1 || factors != 1 {
		t.Fatal("native username/email/password/proof delivery did not share one original registration", err)
	}
}

func usernameSignupCaptchaAssertEvidence(t *testing.T, ctx context.Context, pool *database.Pool, request password.SignupRequest, result password.SignupResult, issuanceCommand string) {
	t.Helper()
	query, _, err := result.Recovery.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	issuance, err := base64.RawURLEncoding.Strict().DecodeString(issuanceCommand)
	if err != nil || len(issuance) != 16 || issuanceCommand == string(query.CommandID) {
		t.Fatal("username proof issuance did not retain a distinct native command")
	}
	var finalized, winners, aliases int
	if err := pool.Raw().QueryRow(ctx, `SELECT
 (SELECT count(*) FROM signup_captcha_risk.captcha_issued_evidence WHERE tenant_id=$1 AND command_id=$2 AND consumer_command_id=$3 AND consumer_purpose='identity.username.signup' AND anonymous_flow_id=$4 AND state='finalized' AND terminal_at>=reserved_at AND terminal_at<expires_at),
 (SELECT count(*) FROM signup_captcha_risk.captcha_replay_winners WHERE tenant_id=$1),
 (SELECT count(*) FROM signup_captcha_risk.captcha_replay_aliases WHERE tenant_id=$1)`, string(request.TenantID), issuance, base64Command(t, result.Recovery), string(request.PreAuthID)).Scan(&finalized, &winners, &aliases); err != nil || finalized != 1 || winners != 1 || aliases != 1 {
		t.Fatal("native risk owner did not finalize exactly one original username signup proof", err)
	}
}

func usernameSignupCaptchaVerifyOriginal(t *testing.T, ctx context.Context, pool *database.Pool, service *SignupService, c SignupConfig, keys *keyring.Provider, request password.SignupRequest, command identity.CommandID) {
	t.Helper()
	history, err := (deliverypg.MigrationSource{Base: kernel.MigrationSource{}, Version: 20, WorkerVersion: 23, PolicyVersion: 24, KeyedVersion: 25, StateVersion: 26}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, migration := range history {
		if migration.Version() > 20 {
			if _, err := pool.Raw().Exec(ctx, migration.UpSQL()); err != nil {
				t.Fatal("existing native verification worker history", err)
			}
		}
	}
	authz, err := authorization.NewDecisionService(signupVerificationWorkerPolicy{authorization.Revision(c.RequestKeys.Policy.PolicyVersion)})
	if err != nil {
		t.Fatal(err)
	}
	profile := delivery.DefaultConfig()
	profile.Production, profile.DedupeTTL = true, 25*time.Hour
	templates := []delivery.Template{{ID: "registration-verify", Version: 1, Channel: delivery.ChannelEmail, Locale: "en", Body: "Verify: {{.link}}", ContentType: "text/plain", RequiredVariables: []string{"link"}, VariableSchema: []delivery.VariableSchema{{Name: "link", Kind: "url", Sensitive: true}}, AllowedOrigins: []string{"https://auth.example.test"}, MaxRenderedBytes: 4096}}
	enqueue, err := deliverypg.NewEnqueueService(ctx, pool, deliverypg.EnqueueConfig{
		Custody:     deliverypg.ContributorConfig{Deployment: "signup-test", CurrentDigestKeyVersion: 1, RetainedDigestKeys: map[uint32][32]byte{1: {67}}, ActiveEnvelopeKeyID: "input", PreparationTimeout: time.Second, ProviderProfiles: map[uint64]deliverypg.ProviderProfile{1: {Provider: "mail", PolicyVersion: 1}}},
		Coordinator: c.Coordinator, PolicyID: c.PolicyID, PolicyVersion: c.RequestKeys.Policy.PolicyVersion, AuditRetentionVersion: 1, Timeout: 3 * time.Second, NamespaceKey: [32]byte{101}, Policies: map[uint64]delivery.Config{1: profile}, StateTracking: true,
	}, service.crypto, authz, templates)
	if err != nil {
		t.Fatal("native original verification delivery owner", err)
	}
	var proof capability.Proof
	deliveries := 0
	worker, err := enqueue.NewWorker(deliverypg.WorkerConfig{Scope: authorization.DecisionContext{PolicyRevision: authorization.Revision(c.RequestKeys.Policy.PolicyVersion), CorrelationID: "username-captcha-verification-worker", Request: authorization.Request{Tenant: authorization.TenantID(request.TenantID), Action: "identity.delivery.process", Subject: authorization.Subject{ID: "verification-worker", Kind: authorization.SubjectServiceAccount}, Resource: authorization.Resource{Type: "identity.delivery-worker", ID: "verification-worker"}}}, ProviderConfigVersion: 1}, signupVerificationSender(func(_ context.Context, attempt delivery.Attempt) (delivery.DeliveryResult, error) {
		if attempt.Recipient != string(request.Email) || !strings.HasPrefix(string(attempt.Body), "Verify: ") {
			t.Error("worker delivered something other than the original username signup email")
			return delivery.DeliveryResult{}, identity.InvalidInputError{Field: "verification_delivery"}
		}
		deliveries++
		link, err := url.Parse(strings.TrimPrefix(string(attempt.Body), "Verify: "))
		if err != nil {
			return delivery.DeliveryResult{}, err
		}
		proof, err = capability.ParseProof(link.Query().Get("token"), capability.DefaultLimits())
		return delivery.DeliveryResult{State: delivery.StateDelivered, ObservedAt: time.Now().UTC()}, err
	}))
	if err != nil {
		t.Fatal(err)
	}
	processed, err := worker.ProcessOne(ctx)
	if err != nil || !processed.Claimed || processed.Completion.State != delivery.StateDelivered || deliveries != 1 {
		t.Fatal("native worker did not deliver exactly one original verification proof", err)
	}
	grant, origin, _, err := c.Verification.Issuer.ReadRegistrationOrigin(ctx, pool, proof)
	if err != nil || origin != command {
		t.Fatal("delivered proof did not retain original username signup", err)
	}
	caller := authorization.DecisionContext{PolicyRevision: authorization.Revision(c.Coordinator.QueryPolicy.PolicyVersion), CorrelationID: "username-captcha-email-confirm", Request: authorization.Request{Tenant: authorization.TenantID(request.TenantID), Action: "identity.email.verification-confirm", Subject: authorization.Subject{ID: "confirmation-service", Kind: authorization.SubjectServiceAccount}, Resource: authorization.Resource{Type: "identity.user", ID: authorization.ResourceID(grant.Payload().Subject)}}}
	spec, _, err := service.ReadRegistrationVerification(ctx, proof, caller)
	if err != nil || spec.Binding.CommandID != command || spec.Binding.OperationID != "identity.username.signup" || spec.Payload.CanonicalAddress.Record().Value != string(request.Email) {
		t.Fatal("selected username owner did not authenticate the original email proof", err)
	}
	callback := spec.Payload.Redirect.String()
	if valid, err := service.ValidateRegistrationVerification(ctx, proof, callback, caller); err != nil || !valid {
		t.Fatal("original username signup email proof did not validate", err)
	}

	const schema = "username_signup_confirmation_risk"
	for _, source := range []migrations.Source{
		riskpg.CounterMigrationSource{Base: riskpg.ReservationMigrationSource{Base: riskpg.IssuanceIDMigrationSource{Base: riskpg.MigrationSource{Schema: schema, Version: 41}, Version: 42}, Version: 43}, Version: 44},
		riskpg.VerificationCounterMigrationSource{Schema: schema, Version: 45},
	} {
		history, err := source.Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, migration := range history {
			if _, err := pool.Raw().Exec(ctx, migration.UpSQL()); err != nil {
				t.Fatal("existing original-grant confirmation history", err)
			}
		}
	}
	digest, err := risk.NewCounterDigestKey(1, bytes.Repeat([]byte{125}, 32))
	if err != nil {
		t.Fatal(err)
	}
	evidence, err := risk.NewEvidenceKey(1, bytes.Repeat([]byte{126}, 32), bytes.Repeat([]byte{127}, 32))
	if err != nil {
		t.Fatal(err)
	}
	c.Verification.Counters, err = riskpg.NewRepository(riskpg.Config{Schema: schema, PolicyVersion: c.Coordinator.AdmissionPolicy.PolicyVersion, EvidenceKeys: []risk.EvidenceKey{evidence}, EnvelopeKeys: map[string][]byte{"wrap": bytes.Repeat([]byte{128}, 32)}, CurrentEnvelopeKey: "wrap", CommandCounters: &risk.CommandCounterPolicyConfig{Policy: signupScreeningPolicy(t), Keys: []risk.CounterDigestKey{digest}}})
	if err != nil {
		t.Fatal(err)
	}
	confirmation, err := NewSignupService(pool, c, keys)
	if err != nil {
		t.Fatal("selected username owner with explicit email confirmation", err)
	}
	id, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	confirmed, err := confirmation.ConfirmRegistrationVerification(ctx, proof, callback, id, "2001:db8::1", caller)
	if err != nil || confirmed.Outcome != identity.CommitOutcomeCommitted || confirmed.Feature == nil || confirmed.Feature.AfterVersion != 2 {
		t.Fatal("original username signup proof did not verify its email", err)
	}
	again, err := confirmation.ConfirmRegistrationVerification(ctx, proof, callback, id, "2001:db8::1", caller)
	if err != nil || again.Outcome != identity.CommitOutcomeCommitted || again.Binding != confirmed.Binding {
		t.Fatal("original email confirmation retry changed its receipt", err)
	}
	processed, err = worker.ProcessOne(ctx)
	if err != nil || processed.Claimed || deliveries != 1 {
		t.Fatal("signup retry or email confirmation enqueued another original delivery", err)
	}
	var emails, names, sessions, consumed, charges int
	if err := pool.Raw().QueryRow(ctx, `SELECT
 (SELECT count(*) FROM identity.identifiers WHERE tenant_id=$1 AND user_id=$2 AND kind='email' AND canonical_value=$3 AND verified AND version=2),
 (SELECT count(*) FROM identity.identifiers WHERE tenant_id=$1 AND user_id=$2 AND kind='username' AND canonical_value='strasse' AND display_value='Straße' AND NOT verified AND version=1),
 (SELECT count(*) FROM signin_sessions.sessions WHERE tenant_id=$1 AND user_id=$2),
 (SELECT count(*) FROM public.capability_identity_one_use WHERE tenant_id=$1 AND capability_id=$4 AND state='finalized' AND uses=1),
 (SELECT count(*) FROM username_signup_confirmation_risk.counter_charges WHERE tenant_id=$1)`, string(request.TenantID), grant.Payload().Subject, string(request.Email), grant.Payload().ID).Scan(&emails, &names, &sessions, &consumed, &charges); err != nil || emails != 1 || names != 1 || sessions != 0 || consumed != 1 || charges != 1 {
		t.Fatal("email confirmation changed username, issued a session or repeated proof/counter effects", err)
	}
}
