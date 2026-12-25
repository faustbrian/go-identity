//go:build integration

package passwordpostgres

import (
	"bytes"
	"context"
	"encoding/base64"
	"net/http"
	"testing"
	"time"

	bearer "github.com/faustbrian/go-authentication/v2"
	auth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	issuerpg "github.com/faustbrian/go-capability/postgres/identity"
	"github.com/faustbrian/go-capability/v2"
	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/delivery"
	deliverypg "github.com/faustbrian/go-identity/delivery/postgres"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	"github.com/faustbrian/go-identity/otp"
	otppg "github.com/faustbrian/go-identity/otp/postgres"
	password "github.com/faustbrian/go-identity/password"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/risk"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	primitive "github.com/faustbrian/go-password/v2"
	database "github.com/faustbrian/go-postgres"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
)

type nativeEmailOTPResetFixture struct {
	ctx          context.Context
	pool         *database.Pool
	service      *EmailOTPResetService
	config       ResetConfig
	selected     EmailOTPResetConfig
	keys         *keyring.Provider
	crypto       *envelope.Service
	mail         deliverypg.ContributorConfig
	signin       *SigninService
	signinConfig SigninConfig
	screens      *int
	user         identity.UserID
	canonical    string
}

// Reuse the established isolated fixture and public Signup for genuine empty
// factor and user-policy provenance. Only starting email verification is seeded;
// every tested reset/delivery/password/session effect uses its real public owner.
func withNativeEmailOTPReset(t *testing.T, run func(*nativeEmailOTPResetFixture)) {
	t.Helper()
	withNativeEmailOTPResetErasure(t, false, run)
}

// withNativeEmailOTPResetErasure selects the coordinator's aborted password
// preparation erasure, installing its exemption first when it is on.
func withNativeEmailOTPResetErasure(t *testing.T, eraseAborted bool, run func(*nativeEmailOTPResetFixture)) {
	t.Helper()
	testNativeSigninPhaseIntegration(t, "native signup prepared input", func(t *testing.T, ctx context.Context, pool *database.Pool, _ *SignupService, signup SignupConfig, keys *keyring.Provider, fresh func(string, byte) password.SignupRequest) {
		signup.AuthorizationNamespace = "users"
		signup.ConfigurationID = "public-signup-selected-email-reset-fixture"
		service, err := NewSignupService(pool, signup, keys)
		if err != nil {
			t.Fatal(err)
		}
		const canonical = "native-reset-account@example.test"
		request := fresh(canonical, 'n')
		request.Password, err = primitive.NewSecret([]byte(" synthetic-password "))
		if err != nil {
			t.Fatal(err)
		}
		defer request.Password.Destroy()
		created, err := service.Signup(ctx, request)
		if err != nil || created.Outcome != identity.CommitOutcomeCommitted {
			t.Fatal("genuine starting account signup", err)
		}
		q, _, err := created.Recovery.Bindings()
		if err != nil {
			t.Fatal(err)
		}
		command, err := base64.RawURLEncoding.DecodeString(string(q.CommandID))
		if err != nil {
			t.Fatal(err)
		}
		var user string
		if err := pool.Raw().QueryRow(ctx, `SELECT user_id FROM identity.registration_bindings WHERE tenant_id=$1 AND command_id=$2`, signinTestTenant, command).Scan(&user); err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Raw().Exec(ctx, `UPDATE identity.identifiers SET verified=true,verification_state=2,verified_at=clock_timestamp() WHERE tenant_id=$1 AND user_id=$2`, signinTestTenant, user); err != nil {
			t.Fatal(err)
		}
		f := newNativeEmailOTPResetFixture(t, ctx, pool, signup, identity.UserID(user), canonical, eraseAborted)
		run(f)
	})
}

func newNativeEmailOTPResetFixture(t *testing.T, ctx context.Context, pool *database.Pool, signup SignupConfig, user identity.UserID, canonical string, eraseAborted bool) *nativeEmailOTPResetFixture {
	t.Helper()
	_, selected := emailOTPResetCompositionFixture(t)
	selected.Issuance.Store.Schema = "email_reset_codes"
	selected.Issuance.Store.GlobalAuthorityID = "signin-deployment"
	selected.Issuance.Store.PreAuth = signup.Session
	base := kernel.CredentialReplacementMigrationSource{Base: kernel.CredentialMigrationSource{Base: kernel.StatusMigrationSource{Base: kernel.MigrationSource{}, Version: 10}, Version: 11}, Version: 12}
	resetReceipts := kernel.CredentialResetMigrationSource{Base: base, Version: 510}
	mfaFactors := mfapg.TOTPFactorMigrationSource{Base: mfapg.ContinuationMigrationSource{Base: mfapg.MigrationSource{Version: 1}, Version: 520}, Version: 521}
	mfaRecovery := mfapg.RecoveryMigrationSource{Base: mfaFactors, Version: 522}
	mfaReferences := mfapg.FactorReferenceMigrationSource{Base: mfaRecovery, Version: 523}
	for _, source := range []migrations.Source{
		mfapg.OTPFactorMigrationSource{Base: mfaReferences, Version: 524},
		kernel.EmailOTPPasswordResetMigrationSource{Base: resetReceipts, Version: 517},
		EmailOTPPasswordResetMigrationSource{Version: 511},
		sessionpg.PasswordResetMigrationSource{Schema: signup.Session.Schema, Version: 513},
		sessionpg.EmailOTPPasswordResetMigrationSource{Schema: signup.Session.Schema, Version: 514},
		sessionpg.PreAuthIssueMigrationSource{Schema: signup.Session.Schema, Version: 516},
		otppg.MigrationSource{Schema: selected.Issuance.Store.Schema, Version: 550},
		otppg.LockoutMigrationSource{Schema: selected.Issuance.Store.Schema, Version: 551},
		otppg.SendFamilyMigrationSource{Schema: selected.Issuance.Store.Schema, Version: 552},
		otppg.IssuanceMigrationSource{Schema: selected.Issuance.Store.Schema, Version: 553},
		otppg.ConsumingMigrationSource{Schema: selected.Issuance.Store.Schema, Version: 554},
		otppg.DecoyChallengeMigrationSource{Schema: selected.Issuance.Store.Schema, Version: 555},
		deliverypg.MigrationSource{Base: kernel.MigrationSource{}, Version: 600, WorkerVersion: 601, PolicyVersion: 602, KeyedVersion: 603, StateVersion: 604},
	} {
		history, err := source.Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, step := range history {
			if step.Version() < 510 || step.Version() == 600 {
				continue
			}
			if _, err := pool.Raw().Exec(ctx, step.UpSQL()); err != nil {
				t.Fatal("selected native forward history", step.Name(), err)
			}
		}
	}
	var factorStorage bool
	if err := pool.Raw().QueryRow(ctx, `SELECT to_regclass('identity_mfa.totp_factors') IS NOT NULL AND to_regclass('identity_mfa.otp_factors') IS NOT NULL`).Scan(&factorStorage); err != nil || !factorStorage {
		t.Fatal("selected MFA admission requires both real pending-factor owners", err)
	}
	keys, err := keyring.New(map[string][]byte{"selected-envelope": bytes.Repeat([]byte{0x71}, 32)})
	if err != nil {
		t.Fatal(err)
	}
	crypto, err := envelope.NewService(keys)
	if err != nil {
		t.Fatal(err)
	}
	mail := deliverypg.ContributorConfig{Deployment: "selected-reset", CurrentDigestKeyVersion: 1, RetainedDigestKeys: map[uint32][32]byte{1: {0x72}}, ActiveEnvelopeKeyID: "selected-envelope", PreparationTimeout: time.Second, ProviderProfiles: map[uint64]deliverypg.ProviderProfile{1: {Provider: "synthetic-mail", PolicyVersion: 1}}}
	owner, err := deliverypg.NewContributor(mail, crypto)
	if err != nil {
		t.Fatal(err)
	}
	renderer, err := delivery.NewTemplateRenderer([]delivery.Template{{ID: "unused-reset-link", Version: 1, Channel: delivery.ChannelEmail, Locale: "en", Body: "{{.link}}", ContentType: "text/plain", RequiredVariables: []string{"link"}, VariableSchema: []delivery.VariableSchema{{Name: "link", Kind: "url", Sensitive: true}}, AllowedOrigins: []string{"https://identity.example.invalid"}, MaxRenderedBytes: 4096}})
	if err != nil {
		t.Fatal(err)
	}
	passwords, err := primitive.New(signup.Repository.HashPolicy)
	if err != nil {
		t.Fatal(err)
	}
	dummy, err := passwords.Hash(ctx, []byte("synthetic selected reset dummy"))
	if err != nil {
		t.Fatal(err)
	}
	profile := signupScreeningPolicy(t, "identity.otp.password-reset")
	screens := 0
	screening := password.HashPreparationConfig{Primitive: passwords, MinimumBytes: 8, MaximumBytes: 128, Timeout: time.Second, DummyHash: dummy, Policy: profile, Now: time.Now, Collect: func(ctx context.Context, scope risk.Context, _ primitive.Secret) ([]risk.Signal, error) {
		screens++
		fact, err := profile.PasswordSignal(ctx, scope, risk.PasswordObservation{ObservedAt: scope.Now, CheckedAt: scope.Now, ValidUntil: scope.Now.Add(time.Hour)})
		return []risk.Signal{fact}, err
	}}
	query := *signup.Coordinator.QueryPolicy
	requestKeys, err := kernel.NewRequestKeyConfig("selected-email-reset", [32]byte{0x6a}, query)
	if err != nil {
		t.Fatal(err)
	}
	coordinator := signup.Coordinator
	coordinator.LeaseDuration = 500 * time.Millisecond
	if eraseAborted {
		history, err := (kernel.UserAnonymizeAbortedPasswordPreparationMigrationSource{Version: 9000, ExemptionVersion: 9001}).Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, step := range history {
			if _, err := pool.Raw().Exec(ctx, step.UpSQL()); err != nil {
				t.Fatal("install the aborted password preparation exemption", step.Name(), err)
			}
		}
		if err := kernel.RequireAbortedPasswordPreparationErasure(ctx, pool); err != nil {
			t.Fatal(err)
		}
		coordinator.EraseAbortedPasswordPreparations = true
	}
	signing := bytes.Repeat([]byte{0x31}, 32)
	signer, err := capability.NewHMACSHA256Signer("selected-reset", signing)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := capability.NewHMACSHA256Verifier(signing)
	if err != nil {
		t.Fatal(err)
	}
	resolver, err := capability.NewKeySet([]capability.Key{{Issuer: "https://identity.test", ID: "selected-reset", Verifier: verifier}})
	if err != nil {
		t.Fatal(err)
	}
	issuer := issuerpg.IssuerConfig{Crypto: capability.ServiceConfig{Issuer: "https://identity.test", Signer: signer, Resolver: resolver, Clock: time.Now, Limits: capability.DefaultLimits()}, Audience: "selected-reset", CurrentReplayKeyVersion: 1, RetainedReplayKeys: map[uint32][32]byte{1: {0x32}}, PreparationTimeout: time.Second}
	config := ResetConfig{Repository: Config{MaximumDuration: 3 * time.Second, HashPolicy: signup.Repository.HashPolicy}, ConfigurationID: "native-selected-email-reset-v1", PolicyID: "email-reset", Profile: password.ResetProfileConfig{Issuer: issuer.Crypto.Issuer, Audience: issuer.Audience, MaximumLifetime: 2 * time.Minute, Callbacks: []string{selected.CallbackURL}, CurrentBindingKeyVersion: 1, RetainedBindingKeys: map[uint32][32]byte{1: {0x77}}}, Issuer: issuer, Screening: screening, Risk: signinTestRisk(t), Coordinator: coordinator, Session: signup.Session, GlobalAuthorityID: "signin-deployment", AuthorizationNamespace: "users", Origins: []string{"https://identity.test"}, ActiveEnvelopeKeyID: "selected-envelope", IdentifierKey: [32]byte{0x6b}}
	config.Request = &ResetRequestConfig{Address: signup.Address, RequestKeys: requestKeys, Lifetime: time.Minute, IssuanceCustody: issuerpg.IssuancePreparationConfig{Deployment: "selected-reset", ActiveEnvelopeKey: "selected-issuer", EnvelopeKeys: map[string][]byte{"selected-issuer": bytes.Repeat([]byte{0x33}, 32)}, VerificationKeys: []issuerpg.PreparationVerificationKey{{ID: "selected-reset", HMAC: signing}}, Clock: time.Now}, Delivery: SignupDeliveryConfig{Owner: owner, Renderer: renderer, Resolver: resolver, Endpoint: selected.CallbackURL, TemplateID: "unused-reset-link", TemplateVersion: 1, ProviderVersion: 1, Locales: []string{"en"}, ScopeKey: [32]byte{0x6c}, Timeout: time.Second}}
	baseService, err := NewResetService(pool, config, keys)
	if err != nil {
		t.Fatal("existing canonical reset owner", err)
	}
	service, err := NewEmailOTPResetService(baseService, selected)
	if err != nil {
		t.Fatal("selected native reset owner", err)
	}
	if err := service.Initialize(ctx); err != nil {
		t.Fatal("selected digest/lockout initialization", err)
	}
	signin, signinConfig := publicSigninFixture(t, pool, signup.Repository.HashPolicy, passwords, dummy, signup.Session, sessionpg.IdentifierAdmissionConfig{GlobalAuthorityID: "signin-deployment", PolicyNamespace: "users", Audience: "backend", AuthenticationMethod: "password", CredentialKind: identity.CredentialPassword, CredentialOwner: "identity/password"})
	return &nativeEmailOTPResetFixture{ctx: ctx, pool: pool, service: service, config: config, selected: selected, keys: keys, crypto: crypto, mail: mail, signin: signin, signinConfig: signinConfig, screens: &screens, user: user, canonical: canonical}
}

func (f *nativeEmailOTPResetFixture) browser(t *testing.T) otp.SendFlow {
	t.Helper()
	return f.browserFor(t, f.canonical)
}

// browserFor issues a genuine original browser bound to canonical's mailbox.
func (f *nativeEmailOTPResetFixture) browserFor(t *testing.T, canonical string) otp.SendFlow {
	t.Helper()
	authz, err := authorization.NewDecisionService(signupVerificationWorkerPolicy{3})
	if err != nil {
		t.Fatal(err)
	}
	executor, err := sessionpg.NewPreAuthIssueExecutor(f.pool, sessionpg.PreAuthIssueExecutorConfig{Repository: f.config.Session, Coordinator: f.config.Coordinator, Authorization: authz, Clock: clock.System{}, ActorID: signinTestActor, Action: session.EmailOTPPasswordRecoveryAction, Origin: f.config.Origins[0], PolicyID: f.config.PolicyID, PolicyVersion: 3, AuditRetentionVersion: 1, Purpose: session.PreAuthEmailOTPPasswordRecovery})
	if err != nil {
		t.Fatal(err)
	}
	cookie, err := session.NewCookiePolicy(session.CookieConfig{Name: "__Host-identity_flow", SameSite: http.SameSiteLaxMode})
	if err != nil {
		t.Fatal(err)
	}
	issuer, err := session.NewPreAuthIssuer(executor, session.PreAuthIssuerConfig{ActorID: signinTestActor, Action: session.EmailOTPPasswordRecoveryAction, Origin: f.config.Origins[0], PolicyID: f.config.PolicyID, PolicyVersion: 3, Clock: signinTestClock{}, MaximumDuration: 3 * time.Second, FlowTTL: 5 * time.Minute, LookupKey: f.selected.FlowKeys[0], TokenSize: 32, Cookie: cookie, Purpose: session.PreAuthEmailOTPPasswordRecovery})
	if err != nil {
		t.Fatal(err)
	}
	mailbox, err := f.service.PasswordResetIdentifierBinding(f.ctx, signinTestTenant, canonical)
	if err != nil {
		t.Fatal(err)
	}
	id, _ := identity.NewCommandID()
	prepared, err := issuer.Prepare(session.PreAuthPrepareInput{CommandID: id, TenantID: signinTestTenant, CorrelationID: string(id), IdentifierBinding: mailbox})
	if err != nil {
		t.Fatal(err)
	}
	issued, err := issuer.Issue(f.ctx, prepared)
	if err != nil || issued.CommitOutcome != identity.CommitOutcomeCommitted {
		t.Fatal("genuine original browser issuance", err)
	}
	raw, err := issued.Token.Reveal()
	if err != nil {
		t.Fatal(err)
	}
	bindings, err := issued.Flow.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	stored, err := sessionpg.ReadPreAuth(f.ctx, phoneResetPrimaryRows{f.pool}, f.config.Session, signinTestTenant, bindings.Binding.ID)
	if err != nil {
		t.Fatal("genuine browser issuance cannot be read back by its native session owner", err)
	}
	storedBinding, err := stored.Bindings()
	if err != nil || storedBinding != bindings {
		t.Fatal("genuine browser issuance changed its original native binding", err)
	}
	flow, err := otp.NewPreAuthSendFlow(bindings.Binding.ID, bearer.NewBearerCredential(raw))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.service.readOriginalBrowser(f.ctx, signinTestTenant, flow, canonical); err != nil {
		t.Fatal("genuine browser rejected selected reset policy, mailbox or cookie", err)
	}
	return flow
}

func (f *nativeEmailOTPResetFixture) deliveredCode(t *testing.T) auth.OneTimeCode {
	t.Helper()
	authz, err := authorization.NewDecisionService(signupVerificationWorkerPolicy{3})
	if err != nil {
		t.Fatal(err)
	}
	policy := delivery.DefaultConfig()
	policy.Production, policy.DedupeTTL = true, 25*time.Hour
	workerService, err := deliverypg.NewEnqueueService(f.ctx, f.pool, deliverypg.EnqueueConfig{Custody: f.mail, Coordinator: f.config.Coordinator, PolicyID: f.config.PolicyID, PolicyVersion: 3, AuditRetentionVersion: 1, Timeout: 3 * time.Second, NamespaceKey: [32]byte{0x6d}, Policies: map[uint64]delivery.Config{1: policy}, StateTracking: true}, f.crypto, authz, f.selected.Issuance.Templates)
	if err != nil {
		t.Fatal(err)
	}
	var code auth.OneTimeCode
	deliveries := 0
	worker, err := workerService.NewWorker(deliverypg.WorkerConfig{Scope: authorization.DecisionContext{PolicyRevision: 3, CorrelationID: "selected-reset-worker", Request: authorization.Request{Tenant: signinTestTenant, Action: "identity.delivery.process", Subject: authorization.Subject{ID: "selected-reset-worker", Kind: authorization.SubjectServiceAccount}, Resource: authorization.Resource{Type: "identity.delivery-worker", ID: "selected-reset-worker"}}}, ProviderConfigVersion: 1}, signupVerificationSender(func(_ context.Context, a delivery.Attempt) (delivery.DeliveryResult, error) {
		if a.Recipient == f.canonical {
			var e error
			code, e = auth.NewOneTimeCode(string(a.Body))
			if e != nil {
				return delivery.DeliveryResult{}, e
			}
			deliveries++
		}
		return delivery.DeliveryResult{State: delivery.StateDelivered, ObservedAt: time.Now().UTC()}, nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	for range 8 {
		if deliveries != 0 {
			break
		}
		processed, err := worker.ProcessOne(f.ctx)
		if err != nil || !processed.Claimed || processed.Completion.State != delivery.StateDelivered {
			t.Fatal("actual selected delivery worker", err)
		}
	}
	if deliveries != 1 {
		t.Fatal("selected code not delivered exactly once")
	}
	return code
}
