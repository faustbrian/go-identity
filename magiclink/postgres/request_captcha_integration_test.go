//go:build integration

package magiclinkpostgres

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/faustbrian/go-audit"
	auditpg "github.com/faustbrian/go-audit/postgres"
	bearerauth "github.com/faustbrian/go-authentication/v2"
	"github.com/faustbrian/go-authorization/v3"
	identifier "github.com/faustbrian/go-identifier/v2"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/email"
	"github.com/faustbrian/go-identity/magiclink"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/risk"
	riskpostgres "github.com/faustbrian/go-identity/risk/postgres"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	database "github.com/faustbrian/go-postgres"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
)

// Reuse the native request fixture without HTTP/consume or replacing installed
// history. Only the provider trust edge is a callback; issuance, replay,
// counters, evidence consumption and encrypted email delivery use real owners.
func testNativeMagicLinkRequestCaptcha(t *testing.T, ctx context.Context, pool *database.Pool, config RequestConfig, keys *keyring.Provider, crypto *envelope.Service, flowKey session.DigestKey, base migrations.Source) {
	t.Helper()
	history, err := (kernel.CounterPreparationMigrationSource{Base: base, Version: 17}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, migration := range history {
		if migration.Version() == 17 {
			if _, err := pool.Raw().Exec(ctx, migration.UpSQL()); err != nil {
				t.Fatal("CAPTCHA preparation history", err)
			}
		}
	}
	for _, source := range []migrations.Source{
		riskpostgres.MigrationSource{Schema: "magic_captcha_risk", Version: 40},
		riskpostgres.CaptchaMigrationSource{Schema: "magic_captcha_risk", Version: 41},
		riskpostgres.CaptchaScopeMigrationSource{Schema: "magic_captcha_risk", Version: 42},
		riskpostgres.CaptchaUseMigrationSource{Schema: "magic_captcha_risk", Version: 43},
		riskpostgres.DurableCounterMigrationSource{Schema: "magic_captcha_risk", Version: 44},
	} {
		history, err := source.Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, migration := range history {
			if _, err := pool.Raw().Exec(ctx, migration.UpSQL()); err != nil {
				t.Fatal("CAPTCHA owner history", err)
			}
		}
	}
	config = requestCaptchaProspectiveConfig(t, ctx, pool, config, base)
	selected := requestCaptchaConfig(t, func() {})
	selected.Issuer.Clock = time.Now
	var verifications, fallbackReads atomic.Int32
	var active magiclink.CaptchaRequest
	var outcome risk.CaptchaOutcome
	var started, resume chan struct{}
	selected.Issuer.Verify = func(call context.Context, input risk.CaptchaVerificationRequest) (risk.CaptchaObservation, error) {
		verifications.Add(1)
		flow, err := input.Flow.Bindings()
		_, bounded := call.Deadline()
		if err != nil || !bounded || call.Err() != nil || !bytes.Equal(input.Token, active.CaptchaToken) || flow.Kind != risk.FlowPreAuth || flow.Tenant != string(active.Request.TenantID) || flow.Operation != "identity.magic-link.request" || flow.AnonymousFlow != string(active.Request.PreAuthID) || flow.PreAuthTransaction != string(active.Request.PreAuthID) || flow.ChallengeID != string(active.Request.PreAuthID) || flow.Subject != "" || flow.Session != "" || flow.Actor != "" {
			return risk.CaptchaObservation{}, risk.ErrInvalidEvidenceRequest
		}
		if started != nil {
			var acknowledged int
			if err := pool.Raw().QueryRow(call, `SELECT count(*) FROM identity.commands WHERE tenant_id=$1 AND purpose='identity.magic-link.request' AND state='pending' AND preparation_started_generation IS NULL AND preparation_ciphertext IS NULL`, requestTestTenant).Scan(&acknowledged); err != nil || acknowledged != 1 {
				return risk.CaptchaObservation{}, risk.ErrInvalidEvidenceRequest
			}
			close(started)
			select {
			case <-resume:
			case <-call.Done():
				return risk.CaptchaObservation{}, call.Err()
			}
		}
		now := time.Now().UTC()
		return risk.CaptchaObservation{Flow: input.Flow, CommandID: input.CommandID, Provider: "turnstile", Site: "magic-site", APIProfile: "siteverify/v0", ConfigurationVersion: "magic-v1", API: "siteverify", Version: "v0", Tier: "free", Outcome: outcome, Hostname: risk.CaptchaString{Available: true, Value: "app.test"}, Origin: risk.CaptchaString{Available: true, Value: "https://app.test"}, Action: risk.CaptchaString{Available: true, Value: "magic-link-request"}, ScoreAvailable: true, Score: 0.9, ObservedAt: now, ExpiresAt: now.Add(time.Minute)}, nil
	}
	policy := requestCaptchaPolicy(t)
	config.Risk = requestCaptchaAdmission(t, pool, policy, selected.Issuer.Keys, &fallbackReads)
	service, err := NewRequestServiceWithCaptcha(pool, config, keys, selected)
	if err != nil {
		t.Fatal("native CAPTCHA request composition", err)
	}
	type effects struct{ commands, evidence, attempts, grants, messages int }
	readEffects := func() effects {
		var got effects
		if err := pool.Raw().QueryRow(ctx, `SELECT (SELECT count(*) FROM identity.commands),(SELECT count(*) FROM magic_captcha_risk.captcha_issued_evidence),(SELECT count(*) FROM magic_captcha_risk.durable_counter_attempts),(SELECT count(*) FROM capability_identity_one_use),(SELECT count(*) FROM identity.delivery_intents)`).Scan(&got.commands, &got.evidence, &got.attempts, &got.grants, &got.messages); err != nil {
			t.Fatal("native CAPTCHA effects", err)
		}
		return got
	}
	workerHistoryInstalled := false
	for _, mode := range []string{"eligible", "suppressed", "prospective", "signup-existing", "rejected", "unavailable"} {
		if !t.Run(mode, func(t *testing.T) {
			request := nativeCaptchaRequest(t, ctx, pool, config, flowKey, mode)
			defer clear(request.CaptchaToken)
			active = request
			outcome = risk.CaptchaSolved
			if mode == "rejected" {
				outcome = risk.CaptchaRejected
			} else if mode == "unavailable" {
				outcome = risk.CaptchaUnavailable
			}
			before, reads := readEffects(), verifications.Load()
			missing := request
			missing.CaptchaToken = nil
			if result, err := service.RequestWithCaptcha(ctx, missing); err == nil || result.Accepted {
				t.Fatal("selected request accepted missing challenge")
			}
			if result, err := service.Request(ctx, request.Request); err == nil || result.Accepted {
				t.Fatal("selected request accepted ordinary entry point")
			}
			if readEffects() != before || verifications.Load() != reads || fallbackReads.Load() != 0 {
				t.Fatal("missing challenge changed native state or consulted a provider")
			}
			var result magiclink.RequestResult
			var err error
			if mode == "eligible" {
				started, resume = make(chan struct{}), make(chan struct{})
				type observation struct {
					result magiclink.RequestResult
					err    error
				}
				finished := make(chan observation, 1)
				generation, cancel := context.WithCancel(ctx)
				observed := false
				defer func() {
					select {
					case <-resume:
					default:
						close(resume)
					}
					cancel()
					if !observed {
						select {
						case <-finished:
						case <-time.After(3 * time.Second):
							t.Error("provider generation did not stop")
						}
					}
				}()
				go func() {
					result, err := service.RequestWithCaptcha(generation, request)
					finished <- observation{result, err}
				}()
				select {
				case <-started:
				case got := <-finished:
					observed = true
					t.Fatal("request returned before original provider generation", got.err)
				case <-ctx.Done():
					t.Fatal("provider generation did not start")
				}
				pending, pendingErr := service.RequestWithCaptcha(ctx, request)
				if pendingErr != nil || pending.Outcome != identity.CommitOutcomeInProgress || pending.Accepted || verifications.Load() != reads+1 {
					t.Fatal("in-flight exact retry repeated provider work", pendingErr)
				}
				close(resume)
				got := <-finished
				observed, result, err = true, got.result, got.err
			} else {
				started, resume = nil, nil
				result, err = service.RequestWithCaptcha(ctx, request)
			}
			after := readEffects()
			if mode == "rejected" || mode == "unavailable" {
				if err == nil || result.Accepted || after.evidence != before.evidence || after.grants != before.grants || after.messages != before.messages {
					t.Fatal("unsolved challenge produced evidence or delivery", err)
				}
				if mode == "unavailable" {
					if service.CaptchaRejected(err) || result.Outcome == identity.CommitOutcomeNotCommitted {
						t.Fatal("provider outage reported as a definite rejection", result.Outcome)
					}
					return
				}
				if !service.CaptchaRejected(err) || result.Outcome != identity.CommitOutcomeNotCommitted {
					t.Fatal("provider rejection was not a definite refusal", result.Outcome, err)
				}
				// A rejected CAPTCHA released its lease without committing.
				if replayed, err := service.KeyedCaptchaRequestReplay(ctx, request); replayed {
					t.Fatal("replay probe true for a rejected CAPTCHA", err)
				}
				// The released key is admitted again at once with a new token.
				corrected := request
				corrected.CaptchaToken = []byte("corrected synthetic provider response")
				active, outcome = corrected, risk.CaptchaSolved
				retried, err := service.RequestWithCaptcha(ctx, corrected)
				if err != nil || !retried.Accepted || retried.CommandID != result.CommandID || readEffects().evidence != before.evidence+1 {
					t.Fatal("corrected token under the rejected key did not commit", err)
				}
				// The token is not part of the intent: once committed, the key
				// probes true whichever token the retry carries.
				for _, probe := range []magiclink.CaptchaRequest{corrected, request} {
					if replayed, err := service.KeyedCaptchaRequestReplay(ctx, probe); err != nil || !replayed {
						t.Fatal("replay probe false for a committed CAPTCHA request", err)
					}
				}
				return
			}
			if err != nil || result.Validate() != nil || !result.Accepted {
				var state string
				var started, retained bool
				inspection := pool.Raw().QueryRow(ctx, `SELECT state::text,preparation_started_generation IS NOT NULL,preparation_ciphertext IS NOT NULL FROM identity.commands WHERE command_id=$1`, mustCommandBytes(t, result.CommandID)).Scan(&state, &started, &retained)
				t.Logf("native request progress: journal=%s started=%t retained=%t commands=%d evidence=%d counters=%d grants=%d messages=%d inspection=%v", state, started, retained, after.commands-before.commands, after.evidence-before.evidence, after.attempts-before.attempts, after.grants-before.grants, after.messages-before.messages, inspection)
				t.Fatalf("native action-bound challenge did not commit request: outcome=%v accepted=%t valid=%t error=%v", result.Outcome, result.Accepted, result.Validate() == nil, err)
			}
			wantDelivery := 0
			if mode == "eligible" || mode == "prospective" || mode == "signup-existing" {
				wantDelivery = 1
			}
			if after.commands-before.commands != 2 || after.evidence-before.evidence != 1 || after.attempts-before.attempts != 1 || after.grants-before.grants != wantDelivery || after.messages-before.messages != wantDelivery || verifications.Load() != reads+1 || fallbackReads.Load() != 0 {
				t.Fatal("request did not conserve exactly one native issuance/use and eligible-only delivery")
			}
			var finalized int
			if err := pool.Raw().QueryRow(ctx, `SELECT count(*) FROM magic_captcha_risk.captcha_issued_evidence WHERE consumer_command_id=$1 AND consumer_purpose='identity.magic-link.request' AND state='finalized'`, mustCommandBytes(t, result.CommandID)).Scan(&finalized); err != nil || finalized != 1 {
				t.Fatal("request did not atomically finalize its one-use evidence", err)
			}
			restarted, err := NewRequestServiceWithCaptcha(pool, config, keys, selected)
			if err != nil {
				t.Fatal(err)
			}
			for range 2 {
				if replayed, err := restarted.RequestWithCaptcha(ctx, request); err != nil || replayed != result {
					t.Fatal("exact native retry changed original acknowledgement", err)
				}
			}
			// The provider response is not request intent: a committed same-key
			// retry with another token replays without provider work.
			changed := request
			changed.CaptchaToken = []byte("other synthetic provider response")
			if replayed, err := restarted.RequestWithCaptcha(ctx, changed); err != nil || replayed != result {
				t.Fatal("committed same-key retry with another token did not replay", err)
			}
			query := identity.RecoveryQuery{CommandID: result.CommandID, TenantID: request.Request.TenantID, AnonymousFlowID: string(request.Request.PreAuthID), ActorID: "ingress", ActorKind: authorization.SubjectServiceAccount, OperationID: "identity.magic-link.request"}
			if recovered, err := restarted.RecoverRequest(ctx, query, request.Request.Caller); err != nil || recovered != result {
				t.Fatal("proof-free recovery changed original acknowledgement", err)
			}
			if readEffects() != after || verifications.Load() != reads+1 {
				t.Fatal("retry/recovery repeated native effects")
			}
			var wire []byte
			var storedGeneration string
			if err := pool.Raw().QueryRow(ctx, `SELECT preparation_ciphertext,preparation_ciphertext_generation::text FROM identity.commands WHERE command_id=$1`, mustCommandBytes(t, result.CommandID)).Scan(&wire, &storedGeneration); err != nil {
				t.Fatal(err)
			}
			generation, err := strconv.ParseUint(storedGeneration, 10, 64)
			if err != nil || generation == 0 {
				t.Fatal("original checkpoint generation", err)
			}
			op := kernel.MagicLinkRequestCaptchaOperation()
			binding := identity.CommandBinding{CommandID: result.CommandID, TenantID: request.Request.TenantID, AnonymousFlowID: string(request.Request.PreAuthID), ActorID: "ingress", ActorKind: authorization.SubjectServiceAccount, OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: 1, PolicyID: config.PolicyID, PolicyVersion: config.RequestKeys.Policy.PolicyVersion, CorrelationID: string(result.CommandID)}
			stored, err := readCaptchaRequestCheckpoint(ctx, restarted, binding, generation, wire, mode == "prospective")
			clear(wire)
			if err != nil || stored.Captcha == nil {
				t.Fatal("original encrypted checkpoint lost signed use", err)
			}
			plain, err := json.Marshal(stored)
			defer clear(plain)
			defer clear(stored.IssuanceWire)
			defer clear(stored.DeliveryWire)
			if err != nil || bytes.Contains(plain, request.CaptchaToken) || bytes.Contains(plain, []byte(base64.StdEncoding.EncodeToString(request.CaptchaToken))) {
				t.Fatal("opaque provider response entered original checkpoint")
			}
			if wantDelivery == 1 {
				proof := captureMagicLinkDeliveryFor(t, ctx, pool, config, crypto, string(request.Request.Email), workerHistoryInstalled)
				workerHistoryInstalled = true
				if proof.ValidateBounds(32, config.Issuer.Crypto.Limits.MaxTokenBytes) != nil {
					t.Fatal("native CAPTCHA request did not deliver original magic link")
				}
				if replayed, err := restarted.RequestWithCaptcha(ctx, request); err != nil || replayed != result || verifications.Load() != reads+1 {
					t.Fatal("delivered request retry repeated provider work", err)
				}
				if mode == "prospective" {
					delivered := readEffects()
					grant, origin, _, superseded, err := restarted.issuer.ReadMagicLinkOrigin(ctx, pool, proof)
					if err != nil || superseded || origin != result.CommandID {
						t.Fatal("prospective delivered link lost original custody", err)
					}
					flow, err := sessionpg.ReadPreAuth(ctx, pool.Raw(), config.Session, request.Request.TenantID, request.Request.PreAuthID)
					if err != nil {
						t.Fatal(err)
					}
					consumeID, _ := identity.NewCommandID()
					caller := request.Request.Caller.Clone()
					caller.Request.Action = "identity.magic-link.consume"
					caller.CorrelationID = string(consumeID)
					consume := magiclink.ConsumeRequest{TenantID: request.Request.TenantID, CommandID: consumeID, PreAuthID: request.Request.PreAuthID, Cookie: request.Request.Cookie, Callback: request.Request.Callback, Origin: request.Request.Origin, Network: request.Request.Network, Device: request.Request.Device, Caller: caller, Token: proof}
					original, err := restarted.readProspectiveOrigin(ctx, consume, flow, grant, origin)
					if err != nil || original.prospective == nil {
						t.Fatal("selected request lost prospective origin recovery", err)
					}
					phase := &consumePhase{service: &ConsumeService{request: restarted}, request: consume, flow: flow, grant: grant, origin: origin, selected: original, signup: original.prospective}
					if err := phase.checkProspectiveScope(time.Now().UTC()); err != nil {
						t.Fatal("selected request changed original prospective possession scope", err)
					}
					if readEffects() != delivered || verifications.Load() != reads+1 {
						t.Fatal("prospective origin recovery repeated request effects")
					}
				}
			}
		}) {
			return
		}
	}
}

func nativeCaptchaRequest(t *testing.T, ctx context.Context, pool *database.Pool, config RequestConfig, flowKey session.DigestKey, mode string) magiclink.CaptchaRequest {
	t.Helper()
	id, _ := identity.NewCommandID()
	flowID, _ := identity.NewPreAuthTransactionID()
	raw := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{115}, 32))
	token, _ := session.ParseToken(raw)
	remember, _ := session.ResolveRememberPolicy(session.BrowserSession, session.LifetimeConfig{Default: session.BrowserSession, AbsoluteTTL: time.Hour, IdleTTL: 30 * time.Minute, RefreshAfter: 5 * time.Minute, FreshFor: 15 * time.Minute})
	now := time.Now().UTC().Truncate(time.Microsecond)
	binding := session.PreAuthBinding{ID: flowID, Intent: session.PreAuthIntent{TenantID: requestTestTenant, Action: "identity.magic-link.consume", Origin: "https://app.test", CallbackURL: "https://app.test/login", Nonce: [32]byte{1}, Remember: remember, PolicyID: config.PolicyID, PolicyVersion: config.Coordinator.AdmissionPolicy.PolicyVersion}, IssuedAt: now, ExpiresAt: now.Add(5 * time.Minute)}
	digest, _ := token.PreAuthDigest(flowKey, binding)
	flow, err := session.NewPreAuthTransaction(session.PreAuthTransactionSpec{Binding: binding, Cookie: digest, Version: 1})
	if err != nil {
		t.Fatal(err)
	}
	if err := sessionpg.InsertPreAuth(ctx, requestTestTx{pool}, config.Session, flow); err != nil {
		t.Fatal(err)
	}
	key, _ := identity.NewIdempotencyKey([]byte("native-magic-captcha-" + mode))
	caller := authorization.DecisionContext{PolicyRevision: 3, CorrelationID: string(id), Request: authorization.Request{Tenant: requestTestTenant, Action: "identity.magic-link.request", Subject: authorization.Subject{ID: "ingress", Kind: authorization.SubjectServiceAccount}}}
	request := magiclink.RequestRequest{TenantID: requestTestTenant, CommandID: id, PreAuthID: flowID, Email: "person@example.test", Intent: magiclink.SignInOnly, Callback: "https://app.test/login", IdempotencyKey: key, Cookie: bearerauth.NewBearerCredential(raw), Caller: caller, Origin: "https://app.test", Network: "192.0.2.1", Device: "fixture"}
	if mode == "suppressed" {
		request.Email = "absent-captcha@example.test"
	} else if mode == "prospective" {
		request.Email, request.Intent = "prospective-captcha@example.test", magiclink.SignupIfAllowed
	} else if mode == "signup-existing" {
		request.Intent = magiclink.SignupIfAllowed
	}
	return magiclink.CaptchaRequest{Request: request, CaptchaToken: []byte("synthetic-native-magic-captcha-" + mode)}
}

func requestCaptchaProspectiveConfig(t *testing.T, ctx context.Context, pool *database.Pool, config RequestConfig, base migrations.Source) RequestConfig {
	t.Helper()
	identifiers := kernel.IdentifierMutationMigrationSource{Base: base, Version: 50}
	registration := kernel.PasswordRegistrationMigrationSource{Base: identifiers, Version: 51}
	acceptance := kernel.PasswordSignupAcceptanceMigrationSource{Base: registration, Version: 52}
	history, err := (kernel.MagicLinkRegistrationMigrationSource{Base: acceptance, Version: 53}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, migration := range history {
		if migration.Version() >= 50 {
			if _, err := pool.Raw().Exec(ctx, migration.UpSQL()); err != nil {
				t.Fatal("prospective request forward history", err)
			}
		}
	}
	normalization, err := identifier.NewNormalizationProfile(identifier.NormalizationProfileSpec{ID: "magic-email", Version: 1, Unicode: identifier.UnicodeNormalizationNFC, MaximumBytes: 512})
	if err != nil {
		t.Fatal(err)
	}
	config.Signup = &SignupConfig{SchemaID: "signup-fields", SchemaVersion: 1, Domain: kernel.MagicLinkRegistrationDomainConfig{ComparisonProfile: "magic-email", EmailPossessionPolicyVersion: 9, CurrentIdentifierKeyVersion: 1, RetainedIdentifierKeys: map[uint32][32]byte{1: {104}}}}
	config.Possession, err = email.NewMagicLinkPossessionPolicy(email.MagicLinkPossessionConfig{Address: email.AddressPolicy{MaximumBytes: 512, Canonicalization: normalization}, Issuer: config.IssuerURL, Audience: config.Issuer.Audience, MaximumLifetime: config.Lifetime, Callbacks: config.Callbacks, Version: 9})
	if err != nil {
		t.Fatal(err)
	}
	config.Issuer.Crypto.Limits.MaxCaveats = 18
	return config
}

func readCaptchaRequestCheckpoint(ctx context.Context, service *RequestService, binding identity.CommandBinding, generation uint64, wire []byte, prospective bool) (storedOutput, error) {
	if !prospective {
		return service.readOriginOutput(ctx, binding, generation, wire)
	}
	aad, err := prospectiveOutputAAD(binding, generation, service.configuration)
	if err != nil {
		return storedOutput{}, err
	}
	sealed, err := envelope.ParseEnvelope(wire)
	if err != nil {
		return storedOutput{}, err
	}
	plain, err := service.crypto.Decrypt(ctx, envelope.DecryptRequest{Envelope: sealed, Context: aad})
	defer clear(plain)
	if err != nil {
		return storedOutput{}, err
	}
	var stored storedOutput
	err = json.Unmarshal(plain, &stored)
	return stored, err
}

func requestCaptchaAdmission(t *testing.T, pool *database.Pool, policy risk.Policy, keys []risk.EvidenceKey, fallbackReads *atomic.Int32) risk.AuthenticationAdmissionCustodyConfig {
	t.Helper()
	dimensionKey, _ := risk.NewCounterDigestKey(1, bytes.Repeat([]byte{116}, 32))
	store, err := riskpostgres.NewDurableCounterStore(riskpostgres.DurableCounterConfig{Pool: pool, Schema: "magic_captcha_risk", Namespace: "magic-captcha", Policy: policy, Keys: []risk.CounterDigestKey{dimensionKey}, ReplayKey: bytes.Repeat([]byte{117}, 32), Tenants: []string{requestTestTenant}, MaximumRecords: 1000, Timeout: time.Second})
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
	policyID, _ := identity.NewCommandID()
	evaluation, err := risk.NewEvaluator(risk.EvaluatorConfig{Policy: policy, Counters: &counters, Clock: time.Now, Timeout: 2 * time.Second, Sources: []risk.Source{
		{Name: "status", Version: "magic-captcha-status-v1", Timeout: time.Second, Read: func(ctx context.Context, scope risk.Context) (risk.Signal, error) {
			return risk.Signal{Tenant: scope.Tenant, Operation: scope.Operation, Attempt: scope.Attempt, Name: "status", State: risk.SignalClean, Trust: risk.ServerVerified, ObservedAt: scope.Now, ExpiresAt: scope.Now.Add(time.Minute)}, ctx.Err()
		}},
		{Name: "captcha", Version: "magic-captcha-native-v1", Timeout: time.Second, Read: func(context.Context, risk.Context) (risk.Signal, error) {
			fallbackReads.Add(1)
			return risk.Signal{}, risk.ErrEvidenceUnavailable
		}},
	}, DecisionAudit: &risk.DecisionAuditConfig{PolicyID: string(policyID), Timeout: time.Second, Delivery: audit.RecorderConfig{Sink: sink, Mode: audit.DeliveryFailClosed}, OnLoss: func(ctx context.Context, lost risk.DecisionDelivery) error {
		_, err := sink.Append(ctx, lost.Record())
		return err
	}}})
	if err != nil {
		t.Fatal(err)
	}
	return risk.AuthenticationAdmissionCustodyConfig{Evaluation: evaluation, ConfigurationID: "magic-captcha-risk-v1", Keys: keys}
}
