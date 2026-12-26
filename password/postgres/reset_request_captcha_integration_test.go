//go:build integration

package passwordpostgres

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/faustbrian/go-audit"
	auditpg "github.com/faustbrian/go-audit/postgres"
	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-identifier/v2"
	identity "github.com/faustbrian/go-identity"
	password "github.com/faustbrian/go-identity/password"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/risk"
	riskpostgres "github.com/faustbrian/go-identity/risk/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	database "github.com/faustbrian/go-postgres"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
)

type committedCaptchaResetPreparationFixture struct {
	commandID    identity.CommandID
	verifyReplay func(*testing.T)
	close        func()
}

// Reuse the public reset fixture's actual verified account, primary owners,
// issuance keys and delivery configuration. Only the provider trust edge is a
// callback; evidence, counted admission and both reset outcomes are native SQL.
func testNativeResetRequestCaptcha(t *testing.T, ctx context.Context, previous *ResetService, keys *keyring.Provider, canonical string) committedCaptchaResetPreparationFixture {
	t.Helper()
	pool := previous.pool
	preparation := kernel.AdmissionPreparationMigrationSource{Base: kernel.PreparationMigrationSource{Base: kernel.MigrationSource{}, Version: 18}, Version: 19}
	history, err := (kernel.CounterPreparationMigrationSource{Base: preparation, Version: 31}).Load(ctx)
	if err != nil {
		t.Fatal("reset CAPTCHA preparation migration", err)
	}
	// The completion disconnect fixture's retention row may already have
	// installed the counter step for its retained declarations.
	var installed bool
	if err := pool.Raw().QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pg_catalog.pg_attribute WHERE attrelid='identity.commands'::pg_catalog.regclass AND attname='preparation_declaration' AND NOT attisdropped)`).Scan(&installed); err != nil {
		t.Fatal(err)
	}
	for _, migration := range history {
		if migration.Version() == 31 && !installed {
			if _, err := pool.Raw().Exec(ctx, migration.UpSQL()); err != nil {
				t.Fatal("reset CAPTCHA preparation installation", err)
			}
		}
	}
	for _, source := range []migrations.Source{
		riskpostgres.MigrationSource{Schema: "reset_captcha_risk", Version: 40},
		riskpostgres.CaptchaMigrationSource{Schema: "reset_captcha_risk", Version: 41},
		riskpostgres.CaptchaScopeMigrationSource{Schema: "reset_captcha_risk", Version: 42},
		riskpostgres.CaptchaUseMigrationSource{Schema: "reset_captcha_risk", Version: 43},
		riskpostgres.DurableCounterMigrationSource{Schema: "reset_captcha_risk", Version: 44},
	} {
		history, err := source.Load(ctx)
		if err != nil {
			t.Fatal("reset CAPTCHA owner migration", err)
		}
		for _, migration := range history {
			if _, err := pool.Raw().Exec(ctx, migration.UpSQL()); err != nil {
				t.Fatal("reset CAPTCHA owner installation", err)
			}
		}
	}
	policy, err := signupCaptchaRuntimePolicy(t, false).WithPasswordResetRequestCaptcha()
	if err != nil {
		t.Fatal("selected reset CAPTCHA policy", err)
	}
	profile := signupCaptchaConfigFixture(t, func() {})
	replayKey, err := risk.NewCaptchaReplayKey(1, bytes.Repeat([]byte{121}, 32))
	if err != nil {
		t.Fatal(err)
	}
	profile.Issuer.Replay, err = risk.NewCaptchaReplayPolicy(risk.CaptchaReplayPolicyConfig{Policy: policy, Provider: "turnstile", Site: "reset-site", APIProfile: "siteverify/v0", ConfigurationVersion: "reset-v1", MaxTokenBytes: 8192, Keys: []risk.CaptchaReplayKey{replayKey}})
	if err != nil {
		t.Fatal(err)
	}
	profile.Issuer.Clock = time.Now
	var verifications, fallbackReads atomic.Int32
	var active password.CaptchaResetRequest
	var issuance identity.CommandID
	providerStarted := make(chan struct{})
	providerResume := make(chan struct{})
	resumeProvider := func() {
		select {
		case <-providerResume:
		default:
			close(providerResume)
		}
	}
	defer resumeProvider()
	profile.Issuer.Verify = func(verifyContext context.Context, input risk.CaptchaVerificationRequest) (risk.CaptchaObservation, error) {
		verifications.Add(1)
		flow, err := input.Flow.Bindings()
		_, bounded := verifyContext.Deadline()
		if err != nil || !bounded || verifyContext.Err() != nil || !bytes.Equal(input.Token, active.CaptchaToken) || flow.Kind != risk.FlowPreAuth || flow.Tenant != string(active.Request.TenantID) || flow.Operation != "identity.password.reset-request" || flow.AnonymousFlow != string(active.Request.CommandID) || flow.PreAuthTransaction != string(active.Request.CommandID) || flow.ChallengeID != string(active.Request.CommandID) || flow.Subject != "" || flow.Session != "" || flow.Actor != "" {
			return risk.CaptchaObservation{}, risk.ErrInvalidEvidenceRequest
		}
		issuance, err = identity.ParseCommandID(input.CommandID)
		if err != nil {
			return risk.CaptchaObservation{}, err
		}
		var acknowledged int
		if err := pool.Raw().QueryRow(verifyContext, `SELECT count(*) FROM identity.commands WHERE tenant_id=$1 AND purpose='identity.password.reset-request' AND state='pending' AND preparation_started_generation=generation AND preparation_ciphertext IS NULL`, string(active.Request.TenantID)).Scan(&acknowledged); err != nil || acknowledged != 1 {
			return risk.CaptchaObservation{}, risk.ErrInvalidEvidenceRequest
		}
		if bytes.Equal(input.Token, []byte("synthetic-native-reset-captcha-token-eligible")) {
			close(providerStarted)
			select {
			case <-providerResume:
			case <-verifyContext.Done():
				return risk.CaptchaObservation{}, verifyContext.Err()
			}
		}
		now := time.Now().UTC()
		return risk.CaptchaObservation{Flow: input.Flow, CommandID: input.CommandID, Provider: "turnstile", Site: "reset-site", APIProfile: "siteverify/v0", ConfigurationVersion: "reset-v1", API: "siteverify", Version: "v0", Tier: "free", Outcome: risk.CaptchaSolved, Hostname: risk.CaptchaString{Available: true, Value: "identity.test"}, Origin: risk.CaptchaString{Available: true, Value: "https://identity.test"}, ScoreAvailable: true, Score: 0.9, ObservedAt: now, ExpiresAt: now.Add(time.Minute)}, nil
	}
	custody, err := risk.NewCaptchaEvidenceCustody(profile.Issuer)
	if err != nil {
		t.Fatal(err)
	}
	repository, err := riskpostgres.NewRepository(riskpostgres.Config{Schema: "reset_captcha_risk", PolicyVersion: 3, EvidenceKeys: profile.Issuer.Keys, EnvelopeKeys: map[string][]byte{"current": bytes.Repeat([]byte{124}, 32)}, CurrentEnvelopeKey: "current", CaptchaCustody: []risk.CaptchaEvidenceCustody{custody}, RetainCaptchaOriginal: true})
	if err != nil {
		t.Fatal(err)
	}
	c := previous.config()
	c.Risk = resetRequestCaptchaAdmission(t, pool, policy, profile.Issuer.Keys, &fallbackReads)
	captcha := ResetRequestCaptchaConfig{ConfigurationID: "reset-request-captcha-v1", Repository: repository, Issuer: profile.Issuer}
	service, err := NewResetServiceWithRequestCaptcha(pool, c, keys, captcha)
	if err != nil {
		t.Fatal("native reset CAPTCHA composition", err)
	}
	var requester password.CaptchaResetRequester = service
	type effects struct{ commands, evidence, attempts, grants, deliveries int }
	readEffects := func(t *testing.T) effects {
		t.Helper()
		var got effects
		if err := pool.Raw().QueryRow(ctx, `SELECT
 (SELECT count(*) FROM identity.commands),
 (SELECT count(*) FROM reset_captcha_risk.captcha_issued_evidence),
 (SELECT count(*) FROM reset_captcha_risk.durable_counter_attempts),
 (SELECT count(*) FROM capability_identity_one_use),
 (SELECT count(*) FROM identity.delivery_intents)`).Scan(&got.commands, &got.evidence, &got.attempts, &got.grants, &got.deliveries); err != nil {
			t.Fatal("reset CAPTCHA effect inspection", err)
		}
		return got
	}
	var accepted password.ResetRequestResult
	var committedRequest password.CaptchaResetRequest
	fixture := committedCaptchaResetPreparationFixture{close: func() {
		clear(committedRequest.CaptchaToken)
		clear(committedRequest.Request.DeliveryLocales)
		committedRequest = password.CaptchaResetRequest{}
	}}
	for _, mode := range []string{"eligible", "suppressed", "suspended"} {
		if !t.Run(mode, func(t *testing.T) {
			id, err := identity.NewCommandID()
			if err != nil {
				t.Fatal(err)
			}
			key, err := identity.NewIdempotencyKey([]byte("synthetic-native-reset-captcha-" + mode))
			if err != nil {
				t.Fatal(err)
			}
			address := canonical
			if mode == "suppressed" {
				address = "missing-captcha-reset@example.test"
			}
			caller := authorization.DecisionContext{PolicyRevision: 3, CorrelationID: string(id), Request: authorization.Request{Tenant: signinTestTenant, Action: "identity.password.reset-request", Subject: authorization.Subject{ID: signinTestActor, Kind: authorization.SubjectServiceAccount}, Resource: authorization.Resource{Type: "identity.request-admission", ID: "identity.password.reset-request"}}}
			request := password.CaptchaResetRequest{Request: password.ResetRequestRequest{TenantID: signinTestTenant, CommandID: id, Identifier: identifier.Input(address), CallbackURL: "https://identity.test/reset", IdempotencyKey: key, Caller: caller, Origin: "https://identity.test", Network: "192.0.2.1", Device: "synthetic-device"}, CaptchaToken: []byte("synthetic-native-reset-captcha-token-" + mode)}
			defer clear(request.CaptchaToken)
			active = request
			before := readEffects(t)
			reads := verifications.Load()
			missing := request
			missing.CaptchaToken = nil
			if result, err := requester.ResetRequestWithCaptcha(ctx, missing); !errors.Is(err, password.ErrPasswordWork) || result.Accepted {
				t.Fatal("selected reset accepted missing CAPTCHA", err)
			}
			if result, err := service.ResetRequest(ctx, request.Request); !errors.Is(err, password.ErrPasswordWork) || result.Accepted {
				t.Fatal("selected reset admitted ordinary unselected entry", err)
			}
			if readEffects(t) != before || verifications.Load() != reads || fallbackReads.Load() != 0 {
				t.Fatal("missing CAPTCHA or ordinary entry reached provider or persisted effects")
			}
			var result password.ResetRequestResult
			if mode == "eligible" || mode == "suspended" {
				var generationStarted <-chan struct{} = providerStarted
				var outputSealing <-chan envelope.Context
				resumeGeneration := resumeProvider
				var user, version, authority string
				if mode == "suspended" {
					if err := pool.Raw().QueryRow(ctx, `SELECT u.user_id,u.version::text,u.authority_version::text FROM identity.users u JOIN identity.identifiers i USING(tenant_id,user_id) WHERE u.tenant_id=$1 AND i.canonical_value=$2 AND u.status='active'`, signinTestTenant, canonical).Scan(&user, &version, &authority); err != nil {
						t.Fatal("select active CAPTCHA reset recipient", err)
					}
					defer func() {
						if _, err := pool.Raw().Exec(ctx, `UPDATE identity.users SET status='active',version=$3::numeric,authority_version=$4::numeric WHERE tenant_id=$1 AND user_id=$2`, signinTestTenant, user, version, authority); err != nil {
							t.Error("restore synthetic CAPTCHA reset recipient", err)
						}
					}()
					barrier := &resetOutputRetentionBarrier{KeyProvider: keys, reached: make(chan envelope.Context, 1), resume: make(chan struct{})}
					previousCrypto := service.crypto
					service.crypto, err = envelope.NewService(barrier)
					if err != nil {
						t.Fatal("compose CAPTCHA reset output-retention boundary", err)
					}
					defer func() { service.crypto = previousCrypto }()
					generationStarted, outputSealing = nil, barrier.reached
					resumeGeneration = func() {
						select {
						case <-barrier.resume:
						default:
							close(barrier.resume)
						}
					}
				}
				type observation struct {
					result password.ResetRequestResult
					err    error
				}
				finished := make(chan observation, 1)
				generationContext, cancelGeneration := context.WithCancel(ctx)
				observed := false
				defer func() {
					resumeGeneration()
					cancelGeneration()
					if !observed {
						select {
						case <-finished:
						case <-time.After(3 * time.Second):
							t.Error("reset CAPTCHA generation did not stop with its context")
						}
					}
				}()
				go func() {
					result, err := requester.ResetRequestWithCaptcha(generationContext, request)
					finished <- observation{result, err}
				}()
				waiting, stop := context.WithTimeout(ctx, 2*time.Second)
				defer stop()
				select {
				case <-generationStarted:
				case <-outputSealing:
				case first := <-finished:
					observed = true
					t.Fatal("reset CAPTCHA returned before provider generation", first.err)
				case <-waiting.Done():
					t.Fatal("reset CAPTCHA did not reach provider generation", waiting.Err())
				}
				pending, _ := requester.ResetRequestWithCaptcha(waiting, request)
				if pending.Validate() != nil || pending.CommandID == "" || pending.Accepted || pending.Outcome != identity.CommitOutcomeInProgress {
					t.Fatal("keyed retry did not retain the provider generation's pending command")
				}
				if mode == "suspended" {
					command, err := base64.RawURLEncoding.Strict().DecodeString(string(pending.CommandID))
					if err != nil {
						t.Fatal("decode pending CAPTCHA reset command", err)
					}
					var preparing bool
					if err := pool.Raw().QueryRow(waiting, `SELECT preparation_started_generation=generation AND preparation_ciphertext IS NULL FROM identity.commands WHERE tenant_id=$1 AND command_id=$2 AND purpose='identity.password.reset-request' AND state='pending'`, signinTestTenant, command).Scan(&preparing); err != nil || !preparing || verifications.Load() != reads+1 {
						t.Fatal("CAPTCHA reset barrier did not follow one verification before output retention", err)
					}
					suspended, err := pool.Raw().Exec(waiting, `UPDATE identity.users SET status='suspended',version=version+1,authority_version=authority_version+1 WHERE tenant_id=$1 AND user_id=$2 AND status='active' AND version=$3::numeric AND authority_version=$4::numeric`, signinTestTenant, user, version, authority)
					if err != nil || suspended.RowsAffected() != 1 {
						t.Fatal("commit concurrent CAPTCHA reset recipient suspension", err)
					}
				} else {
					query := identity.RecoveryQuery{TenantID: request.Request.TenantID, CommandID: pending.CommandID, AnonymousFlowID: string(id), ActorID: signinTestActor, ActorKind: authorization.SubjectServiceAccount, OperationID: "identity.password.reset-request"}
					recovered, _ := service.RecoverResetRequest(waiting, query, request.Request.Caller)
					if recovered.Validate() != nil || recovered.CommandID != pending.CommandID || recovered.Accepted || recovered.Outcome != identity.CommitOutcomeInProgress {
						t.Fatal("pending CAPTCHA reset recovery lost its exact original command")
					}
				}
				resumeGeneration()
				select {
				case first := <-finished:
					observed = true
					result, err = first.result, first.err
				case <-waiting.Done():
					t.Fatal("reset CAPTCHA generation did not finish after provider release", waiting.Err())
				}
				if result.CommandID != pending.CommandID {
					t.Fatal("completed CAPTCHA reset changed its pending command identity")
				}
			} else {
				result, err = requester.ResetRequestWithCaptcha(ctx, request)
			}
			if err != nil || result.Validate() != nil || !result.Accepted || result.Outcome != identity.CommitOutcomeCommitted {
				t.Fatal("native reset CAPTCHA did not return accepted receipt", err)
			}
			if mode == "eligible" {
				accepted = result
				committedRequest = request
				committedRequest.CaptchaToken = bytes.Clone(request.CaptchaToken)
				committedRequest.Request.Caller = request.Request.Caller.Clone()
				committedRequest.Request.DeliveryLocales = slices.Clone(request.Request.DeliveryLocales)
				fixture.commandID = result.CommandID
			} else if result.Accepted != accepted.Accepted || result.Outcome != accepted.Outcome {
				t.Fatal("suppressed CAPTCHA reset changed public receipt shape")
			}
			op := kernel.PasswordResetRequestCaptchaOperation()
			binding := identity.CommandBinding{CommandID: result.CommandID, TenantID: request.Request.TenantID, AnonymousFlowID: string(id), ActorID: signinTestActor, ActorKind: authorization.SubjectServiceAccount, OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: op.SchemaVersion, PolicyID: c.PolicyID, PolicyVersion: 3, CorrelationID: string(result.CommandID)}
			wantIssuance, err := kernel.PasswordResetRequestCaptchaIssuanceID(binding)
			if err != nil || issuance != wantIssuance || issuance == result.CommandID {
				t.Fatal("reset CAPTCHA lost original distinct issuance identity", err)
			}
			command, err := base64.RawURLEncoding.Strict().DecodeString(string(result.CommandID))
			if err != nil {
				t.Fatal(err)
			}
			issue, err := base64.RawURLEncoding.Strict().DecodeString(string(issuance))
			if err != nil {
				t.Fatal(err)
			}
			var finalized, grants, deliveries int
			if err := pool.Raw().QueryRow(ctx, `SELECT
 (SELECT count(*) FROM reset_captcha_risk.captcha_issued_evidence WHERE tenant_id=$1 AND command_id=$2 AND consumer_command_id=$3 AND consumer_purpose='identity.password.reset-request' AND anonymous_flow_id=$4 AND user_id='' AND state='finalized' AND terminal_at>=reserved_at AND terminal_at<expires_at),
 (SELECT count(*) FROM capability_identity_one_use WHERE origin_command_id=$5),
 (SELECT count(*) FROM identity.delivery_intents WHERE command_id=$3)`, string(binding.TenantID), issue, command, string(id), string(result.CommandID)).Scan(&finalized, &grants, &deliveries); err != nil {
				t.Fatal("reset CAPTCHA original consumption inspection", err)
			}
			wantDelivery := 1
			if mode == "suppressed" || mode == "suspended" {
				wantDelivery = 0
			}
			if finalized != 1 || grants != wantDelivery || deliveries != wantDelivery {
				t.Fatal("reset CAPTCHA did not atomically finalize one-use evidence and selected issuance/delivery")
			}
			want := before
			want.commands += 2
			want.evidence++
			want.attempts++
			want.grants += wantDelivery
			want.deliveries += wantDelivery
			if readEffects(t) != want || verifications.Load() != reads+1 || fallbackReads.Load() != 0 {
				t.Fatal("reset CAPTCHA bypassed counted admission or duplicated native effects")
			}
			restarted, err := NewResetServiceWithRequestCaptcha(pool, c, keys, captcha)
			if err != nil {
				t.Fatal("reconstructed reset CAPTCHA composition", err)
			}
			for range 2 {
				retry := request
				retry.Request.Caller = request.Request.Caller.Clone()
				correlation, err := identity.NewCommandID()
				if err != nil {
					t.Fatal(err)
				}
				retry.Request.Caller.CorrelationID = string(correlation)
				again, err := restarted.ResetRequestWithCaptcha(ctx, retry)
				if err != nil || again != result || readEffects(t) != want || verifications.Load() != reads+1 || fallbackReads.Load() != 0 {
					t.Fatal("keyed reset CAPTCHA retry changed receipt, reverified or issued again", err)
				}
			}
			fields, err := service.request.intentFields(request.Request, c.IdentifierKey)
			if err != nil {
				t.Fatal("reset CAPTCHA original keyed intent", err)
			}
			fields = append(fields, resetRequestCaptchaTokenField(service.request.profile, c.IdentifierKey, request.CaptchaToken))
			original, err := identity.NewFeatureCommand(identity.FeatureCommandSpec{Binding: binding, Operation: op, Fields: fields})
			if err != nil {
				t.Fatal("reset CAPTCHA original command", err)
			}
			phase := &resetRequestPhase{service: service, runtime: service.request, original: original}
			var ciphertext []byte
			var storedGeneration string
			if err := pool.Raw().QueryRow(ctx, `SELECT preparation_ciphertext,preparation_ciphertext_generation::text FROM identity.commands WHERE command_id=$1`, command).Scan(&ciphertext, &storedGeneration); err != nil {
				t.Fatal("reset CAPTCHA checkpoint inspection", err)
			}
			defer clear(ciphertext)
			generation, err := strconv.ParseUint(storedGeneration, 10, 64)
			if err != nil || generation == 0 {
				t.Fatal("reset CAPTCHA checkpoint generation", err)
			}
			aad, err := phase.outputAAD(generation)
			if err != nil {
				t.Fatal("reset CAPTCHA checkpoint binding", err)
			}
			sealed, err := envelope.ParseEnvelope(ciphertext)
			if err != nil {
				t.Fatal("reset CAPTCHA checkpoint envelope", err)
			}
			plain, err := service.crypto.Decrypt(ctx, envelope.DecryptRequest{Envelope: sealed, Context: aad})
			defer clear(plain)
			if err != nil || bytes.Contains(plain, request.CaptchaToken) || bytes.Contains(plain, []byte(base64.StdEncoding.EncodeToString(request.CaptchaToken))) || bytes.Contains(plain, []byte(hex.EncodeToString(request.CaptchaToken))) {
				t.Fatal("reset CAPTCHA checkpoint retained provider token or could not be authenticated")
			}
			var checkpoint resetStoredRequestOutput
			if err := json.Unmarshal(plain, &checkpoint); err != nil || checkpoint.Captcha == nil || checkpoint.Captcha.Plan.IssuanceCommandID != string(issuance) {
				t.Fatal("reset CAPTCHA checkpoint omitted original token-free signed custody")
			}
			if mode == "suspended" {
				wantRecipient := resetStoredRecipient{Query: checkpoint.Recipient.Query, Suppressed: true}
				if checkpoint.Recipient.Query.CanonicalValue != canonical || !reflect.DeepEqual(checkpoint.Recipient, wantRecipient) || checkpoint.Credential != (resetStoredCredential{}) || checkpoint.Enabled || checkpoint.Origin != (resetRecipientOrigin{}) || !reflect.DeepEqual(checkpoint.Issuance, resetStoredRequestIssuance{}) || len(checkpoint.IssuanceWire) != 0 || len(checkpoint.DeliveryWire) != 0 {
					t.Fatal("suspended CAPTCHA reset retained recipient, credential or delivery artifacts")
				}
				var originalEvidence string
				if err := pool.Raw().QueryRow(ctx, `SELECT row_to_json(e)::text FROM reset_captcha_risk.captcha_issued_evidence e WHERE command_id=$1`, issue).Scan(&originalEvidence); err != nil {
					t.Fatal("read original finalized CAPTCHA custody", err)
				}
				query := identity.RecoveryQuery{TenantID: request.Request.TenantID, CommandID: result.CommandID, AnonymousFlowID: string(id), ActorID: signinTestActor, ActorKind: authorization.SubjectServiceAccount, OperationID: "identity.password.reset-request"}
				for range 2 {
					if recovered, err := restarted.RecoverResetRequest(ctx, query, request.Request.Caller); err != nil || recovered != result {
						t.Fatal("suspended CAPTCHA reset recovery changed its accepted receipt", err)
					}
					if replayed, err := restarted.ResetRequestWithCaptcha(ctx, request); err != nil || replayed != result {
						t.Fatal("suspended CAPTCHA reset retry changed its accepted receipt", err)
					}
					var retained []byte
					var evidence string
					if err := pool.Raw().QueryRow(ctx, `SELECT (SELECT preparation_ciphertext FROM identity.commands WHERE command_id=$1),(SELECT row_to_json(e)::text FROM reset_captcha_risk.captcha_issued_evidence e WHERE command_id=$2)`, command, issue).Scan(&retained, &evidence); err != nil {
						t.Fatal("inspect retained CAPTCHA reset custody", err)
					}
					unchanged := bytes.Equal(retained, ciphertext) && evidence == originalEvidence
					clear(retained)
					if !unchanged || readEffects(t) != want || verifications.Load() != reads+1 || fallbackReads.Load() != 0 {
						t.Fatal("suspended CAPTCHA reset replay changed original custody or repeated effects")
					}
				}
			}
			rows, err := pool.Raw().Query(ctx, `SELECT row_to_json(e)::text FROM reset_captcha_risk.captcha_issued_evidence e WHERE command_id=$1
 UNION ALL SELECT row_to_json(c)::text FROM identity.commands c WHERE command_id IN($1,$2)
 UNION ALL SELECT row_to_json(a)::text FROM reset_captcha_risk.captcha_replay_aliases a WHERE command_id=$1`, issue, command)
			if err != nil {
				t.Fatal("reset CAPTCHA retained-state inspection", err)
			}
			defer rows.Close()
			for rows.Next() {
				var stored string
				if err := rows.Scan(&stored); err != nil || strings.Contains(stored, string(request.CaptchaToken)) || strings.Contains(stored, base64.StdEncoding.EncodeToString(request.CaptchaToken)) || strings.Contains(stored, hex.EncodeToString(request.CaptchaToken)) {
					t.Fatal("reset CAPTCHA persisted provider token or unreadable retained state")
				}
			}
			if err := rows.Err(); err != nil {
				t.Fatal("reset CAPTCHA retained-state rows", err)
			}
		}) {
			return fixture
		}
	}
	fixture.verifyReplay = func(t *testing.T) {
		t.Helper()
		before := readEffects(t)
		reads, fallbacks := verifications.Load(), fallbackReads.Load()
		restarted, err := NewResetServiceWithRequestCaptcha(pool, c, keys, captcha)
		if err != nil {
			t.Fatal("reconstructed committed reset CAPTCHA composition", err)
		}
		query := identity.RecoveryQuery{TenantID: committedRequest.Request.TenantID, CommandID: accepted.CommandID, AnonymousFlowID: string(committedRequest.Request.CommandID), ActorID: signinTestActor, ActorKind: authorization.SubjectServiceAccount, OperationID: "identity.password.reset-request"}
		for range 2 {
			retry := committedRequest
			retry.Request.Caller = committedRequest.Request.Caller.Clone()
			correlation, err := identity.NewCommandID()
			if err != nil {
				t.Fatal(err)
			}
			retry.Request.Caller.CorrelationID = string(correlation)
			again, err := restarted.ResetRequestWithCaptcha(ctx, retry)
			if err != nil || again != accepted {
				t.Fatal("committed reset CAPTCHA keyed retry changed its original receipt", err)
			}
			recovered, err := restarted.RecoverResetRequest(ctx, query, retry.Request.Caller)
			if err != nil || recovered != accepted {
				t.Fatal("committed reset CAPTCHA recovery changed its original receipt", err)
			}
			if readEffects(t) != before || verifications.Load() != reads || fallbackReads.Load() != fallbacks {
				t.Fatal("committed reset CAPTCHA replay repeated verification or durable effects")
			}
		}
	}
	return fixture
}

func resetRequestCaptchaAdmission(t *testing.T, pool *database.Pool, policy risk.Policy, evidenceKeys []risk.EvidenceKey, fallbackReads *atomic.Int32) risk.AuthenticationAdmissionCustodyConfig {
	t.Helper()
	dimensionKey, err := risk.NewCounterDigestKey(1, bytes.Repeat([]byte{125}, 32))
	if err != nil {
		t.Fatal(err)
	}
	store, err := riskpostgres.NewDurableCounterStore(riskpostgres.DurableCounterConfig{Pool: pool, Schema: "reset_captcha_risk", Namespace: "reset-captcha", Policy: policy, Keys: []risk.CounterDigestKey{dimensionKey}, ReplayKey: bytes.Repeat([]byte{126}, 32), Tenants: []string{signinTestTenant}, MaximumRecords: 1000, Timeout: time.Second})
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
			{Name: "status", Version: "reset-captcha-status-v1", Timeout: time.Second, Read: func(ctx context.Context, scope risk.Context) (risk.Signal, error) {
				return risk.Signal{Tenant: scope.Tenant, Operation: scope.Operation, Attempt: scope.Attempt, Name: "status", State: risk.SignalClean, Trust: risk.ServerVerified, ObservedAt: scope.Now, ExpiresAt: scope.Now.Add(time.Minute)}, ctx.Err()
			}},
			{Name: "captcha", Version: "reset-captcha-native-v1", Timeout: time.Second, Read: func(context.Context, risk.Context) (risk.Signal, error) {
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
	return risk.AuthenticationAdmissionCustodyConfig{Evaluation: evaluation, ConfigurationID: "reset-captcha-risk-v1", Keys: evidenceKeys}
}
