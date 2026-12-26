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

	auth "github.com/faustbrian/go-authentication/v2"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/otp"
	password "github.com/faustbrian/go-identity/password"
	"github.com/faustbrian/go-identity/phone"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/risk"
	riskpg "github.com/faustbrian/go-identity/risk/postgres"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	database "github.com/faustbrian/go-postgres"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
)

// An absent, unverified or ineligible account must not be distinguishable
// from an eligible one: under suppression its selection carries only the
// authenticated flow, and its initiation risk runs the same providers and
// counters through the subjectless suppressed executor.
func TestNativePhonePasswordRecoverySuppressedSelectionAndRisk(t *testing.T) {
	testNativeSigninPhaseIntegration(t, "phone password recovery suppression", func(t *testing.T, ctx context.Context, pool *database.Pool, signup *SignupService, c SignupConfig, keys *keyring.Provider, fresh func(string, byte) password.SignupRequest) {
		testNativePhoneEnrollment(t, ctx, pool, signup, c, keys, fresh, session.CredentialBearer, "normal", func(config SigninConfig, numbers *phone.NumberPolicy, registration password.SignupRequest, user identity.UserID) {
			source := func(suppress bool) *phonePasswordRecoverySource {
				s, err := newPhonePasswordRecoverySource(pool, config, numbers)
				if err != nil {
					t.Fatal(err)
				}
				s.suppress = suppress
				return s
			}
			request := func(e164 string) phone.PasswordResetRequestRequestSpec {
				return suppressionTestRequest(t, ctx, pool, config, numbers, registration.TenantID, e164)
			}
			_, secret := testNativeEnrolledPhoneTOTP(t, ctx, pool, config, registration, user, keys)
			defer clear(secret)
			config.Origins, config.CallbackURLs = []string{"https://identity.test"}, []string{"https://identity.test/reset"}
			registered, absent := request("+12025550123"), request("+12025550199")

			if _, err := source(false).prepare(ctx, absent); !isForbidden(err) {
				t.Fatal("absent number was not refused without suppression", err)
			}
			suppressed, err := source(true).prepare(ctx, absent)
			if err != nil || !suppressed.suppressed || suppressed.recipient.User.ID != "" || suppressed.observedAt.IsZero() {
				t.Fatal("absent number was not suppressed", err)
			}
			flow, err := suppressed.flow.Bindings()
			if err != nil || flow.Binding.Intent.IdentifierBinding == ([32]byte{}) {
				t.Fatal("suppressed selection lost its authenticated flow", err)
			}
			eligible, err := source(true).prepare(ctx, registered)
			if err != nil || eligible.suppressed || eligible.recipient.User.ID != user {
				t.Fatal("suppression changed an eligible selection", err)
			}

			var calls atomic.Int32
			rc := suppressionTestRiskConfig(t, ctx, pool, config, registration.TenantID, &calls)
			off := rc
			off.Store.SuppressedInitiation = false
			if _, err := newPhonePasswordRecoverySuppressedRisk(pool, off, absent.Caller, flow.Binding.ID); err == nil {
				t.Fatal("suppressed risk built without the risk opt-in")
			}
			completion := absent.Caller.Clone()
			completion.Request.Action = "identity.phone.password-reset-complete"
			if _, err := newPhonePasswordRecoverySuppressedRisk(pool, rc, completion, flow.Binding.ID); err == nil {
				t.Fatal("suppressed risk built for completion")
			}

			subjectless, err := newPhonePasswordRecoverySuppressedRisk(pool, rc, absent.Caller, flow.Binding.ID)
			if err != nil {
				t.Fatal("suppressed risk construction", err)
			}
			original := phoneResetOriginalRisk(absent, suppressed)
			if original.Recovery.Binding.Subject != "" || original.Recovery.Binding.PreAuthTransaction != string(flow.Binding.ID) {
				t.Fatal("suppressed initiation named a subject or another flow")
			}
			issued, err := subjectless.issuer.Evaluate(ctx, original)
			if err != nil || issued.Outcome != risk.EvidenceCommitted || issued.Evidence.Reference.Reveal() == "" {
				t.Fatal("suppressed initiation risk was not issued", err, issued.Outcome)
			}
			observed := calls.Load()
			if observed != 4 {
				t.Fatal("suppressed initiation skipped providers", observed)
			}
			again, err := subjectless.issuer.Evaluate(ctx, original)
			if err != nil || again.Evidence.Reference != issued.Evidence.Reference || !again.Evidence.ExpiresAt.Equal(issued.Evidence.ExpiresAt) || calls.Load() != observed {
				t.Fatal("suppressed risk replay re-evaluated or renewed", err)
			}

			bound, err := newPhonePasswordRecoveryRisk(pool, rc, registered.Caller, user)
			if err != nil {
				t.Fatal(err)
			}
			userBound, err := bound.issuer.Evaluate(ctx, phoneResetOriginalRisk(registered, eligible))
			if err != nil || userBound.Outcome != issued.Outcome || calls.Load() != 2*observed {
				t.Fatal("eligible and suppressed initiation risk differ", err, userBound.Outcome, calls.Load())
			}
			var stored int
			if err := pool.Raw().QueryRow(ctx, `SELECT count(*) FROM phone_reset_suppressed_risk.issued_evidence WHERE user_id='' AND purpose='phone-password-reset-initiate'`).Scan(&stored); err != nil || stored != 1 {
				t.Fatal("suppressed evidence row", err, stored)
			}
			number, _ := absent.Number.Record()
			var leaked bool
			if err := pool.Raw().QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM phone_reset_suppressed_risk.issued_evidence e WHERE position($1 in e::text)>0 OR position(encode(convert_to($1,'UTF8'),'hex') in e::text)>0)`, number.E164).Scan(&leaked); err != nil || leaked {
				t.Fatal("suppressed evidence retained the plaintext number", err)
			}

			// An account with a disabled or absent password, or without a
			// confirmed TOTP, is ineligible: refused exactly as before without
			// suppression, suppressed with it.
			for _, change := range []struct {
				name    string
				sql     []string
				refusal func(error) bool
			}{
				{"disabled password", []string{`UPDATE identity.credential_references SET enabled=false WHERE tenant_id=$1 AND user_id=$2`}, isForbidden},
				{"missing authority row", []string{`UPDATE identity.credential_references SET enabled=true WHERE tenant_id=$1 AND user_id=$2`, `UPDATE authorization_subject_authorities SET policy_namespace=policy_namespace||'.moved' WHERE tenant_id=$1 AND subject_id=$2`}, func(err error) bool { return errors.Is(err, password.ErrPasswordWork) }},
				{"no confirmed TOTP", []string{`UPDATE authorization_subject_authorities SET policy_namespace=left(policy_namespace,length(policy_namespace)-6) WHERE tenant_id=$1 AND subject_id=$2 AND policy_namespace LIKE '%.moved'`, `UPDATE identity_mfa.totp_factors SET state=3,encrypted_secret=NULL,last_step=NULL WHERE tenant_id=$1 AND user_id=$2`}, isForbidden},
				{"absent password", []string{`DELETE FROM identity_password.credentials WHERE tenant_id=$1 AND user_id=$2`}, func(err error) bool { return errors.Is(err, password.ErrPasswordWork) }},
			} {
				name := change.name
				for _, sql := range change.sql {
					if _, err := pool.Raw().Exec(ctx, sql, string(registration.TenantID), string(user)); err != nil {
						t.Fatal(name, err)
					}
				}
				if _, err := source(false).prepare(ctx, registered); !change.refusal(err) {
					t.Fatal(name, "was not refused as before without suppression", err)
				}
				ineligible, err := source(true).prepare(ctx, registered)
				if err != nil || !ineligible.suppressed || ineligible.recipient.User.ID != "" {
					t.Fatal(name, "was not suppressed", err)
				}
			}

			// A tenant-wide disabled directory refuses every number alike.
			if _, err := pool.Raw().Exec(ctx, `UPDATE identity.tenant_authorities SET enabled=false WHERE tenant_id=$1`, string(registration.TenantID)); err != nil {
				t.Fatal(err)
			}
			if _, err := source(true).prepare(ctx, request("+12025550198")); !isForbidden(err) {
				t.Fatal("disabled directory suppressed an absent number", err)
			}
		})
	})
}

func isForbidden(err error) bool {
	_, forbidden := errors.AsType[identity.ForbiddenError](err)
	return forbidden
}

// suppressionTestRequest authenticates a fresh recovery flow for e164, whether
// or not any account holds that number.
func suppressionTestRequest(t *testing.T, ctx context.Context, pool *database.Pool, config SigninConfig, numbers *phone.NumberPolicy, tenant identity.TenantID, e164 string) phone.PasswordResetRequestRequestSpec {
	t.Helper()
	number, err := numbers.Canonicalize(ctx, e164)
	if err != nil {
		t.Fatal(err)
	}
	target, err := phone.PasswordResetIdentifierBinding(number, tenant, config.IdentifierKey)
	if err != nil {
		t.Fatal(err)
	}
	id, _ := identity.NewPreAuthTransactionID()
	command, _ := identity.NewCommandID()
	issuance, _ := identity.NewCommandID()
	at := time.Now().UTC().Truncate(time.Microsecond)
	binding := session.PreAuthBinding{ID: id, Intent: session.PreAuthIntent{TenantID: tenant, Purpose: session.PreAuthPhonePasswordRecovery, Action: "identity.phone.password-reset-request", Origin: "https://identity.test", CallbackURL: "https://identity.test/reset", Nonce: [32]byte{211}, PolicyID: config.PolicyID, PolicyVersion: config.Coordinator.AdmissionPolicy.PolicyVersion, IdentifierBinding: target}, IssuedAt: at, ExpiresAt: at.Add(time.Minute)}
	token, err := session.NewToken(32)
	if err != nil {
		t.Fatal(err)
	}
	digest, err := token.PreAuthDigest(config.FlowKeys[0], binding)
	if err != nil {
		t.Fatal(err)
	}
	original, err := session.NewPreAuthTransaction(session.PreAuthTransactionSpec{Binding: binding, Cookie: digest, Version: 1})
	if err != nil {
		t.Fatal(err)
	}
	if err = sessionpg.InsertPreAuth(ctx, signinTestTx{pool}, config.Session, original); err != nil {
		t.Fatal(err)
	}
	wire, err := token.Reveal()
	if err != nil {
		t.Fatal(err)
	}
	flow, err := otp.NewPreAuthSendFlow(id, auth.NewBearerCredential(wire))
	if err != nil {
		t.Fatal(err)
	}
	part := base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	ref, err := risk.ParseRiskEvidenceRef("re1.1." + part + "." + part)
	if err != nil {
		t.Fatal(err)
	}
	key, _ := identity.NewIdempotencyKey([]byte("phone-recovery-suppression-" + e164))
	caller := authorization.DecisionContext{PolicyRevision: 3, Request: authorization.Request{Tenant: authorization.TenantID(tenant), Subject: authorization.Subject{Kind: authorization.SubjectServiceAccount, ID: signinTestActor}, Action: "identity.phone.password-reset-request", Resource: authorization.Resource{Type: "identity.user"}}}
	return phone.PasswordResetRequestRequestSpec{TenantID: tenant, CommandID: command, Number: number, Flow: flow, RiskEvidence: ref, RiskIssuanceCommandID: issuance, IdempotencyKey: key, Caller: caller, Origin: binding.Intent.Origin, Network: "192.0.2.1", Device: "recovery-browser"}
}

// suppressionTestRiskConfig installs the actual risk schema with the
// suppression migration and opts in. Only provider observations are
// controlled; the status source reports tenant-level status, since an
// initiation names no subject in its risk context.
func suppressionTestRiskConfig(t *testing.T, ctx context.Context, pool *database.Pool, config SigninConfig, tenant identity.TenantID, calls *atomic.Int32) phonePasswordRecoveryRiskConfig {
	t.Helper()
	const schema = "phone_reset_suppressed_risk"
	base := riskpg.ReservationMigrationSource{Base: riskpg.IssuanceIDMigrationSource{Base: riskpg.MigrationSource{Schema: schema, Version: 110}, Version: 111}, Version: 112}
	for _, source := range []migrations.Source{riskpg.IssuedEvidenceSuppressionMigrationSource{Base: base, Schema: schema, Version: 113, ValidationVersion: 114}, riskpg.DurableCounterMigrationSource{Schema: schema, Version: 115}} {
		history, err := source.Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, step := range history {
			if _, err := pool.Raw().Exec(ctx, step.UpSQL()); err != nil {
				t.Fatal("actual suppressed risk schema", err)
			}
		}
	}
	if err := riskpg.CheckIssuedEvidenceSuppressionStorage(ctx, pool, schema, time.Second); err != nil {
		t.Fatal("suppressed risk storage", err)
	}
	pc := risk.PolicyConfig{Version: 3, Limits: risk.VelocityLimits{MaxDimensions: 4, MaxCounters: 16, MaxWindow: time.Hour, MaxLimit: 120, KeyBytes: 64, RetryAfterMax: time.Hour}, Profiles: []risk.Profile{
		{Class: risk.Authentication, Phase: risk.BeforeCredential, Dimensions: []risk.Dimension{risk.TenantDimension, risk.NetworkDimension, risk.DeviceDimension, risk.IdentifierDimension}, Window: 5 * time.Minute, Limit: 10, ThresholdAction: risk.Throttle, EvidenceTTL: 5 * time.Minute, Unknown: risk.DenyUnknown, MaxCounters: 4},
		{Class: risk.CredentialMutation, Phase: risk.ReserveWithCommand, Dimensions: []risk.Dimension{risk.TenantDimension, risk.SubjectDimension, risk.SessionDimension, risk.NetworkDimension}, Window: 15 * time.Minute, Limit: 5, ThresholdAction: risk.Deny, EvidenceTTL: 15 * time.Minute, Unknown: risk.DenyUnknown, MaxCounters: 4},
		{Class: risk.Privileged, Phase: risk.ReserveWithCommand, Dimensions: []risk.Dimension{risk.TenantDimension, risk.ActorDimension, risk.ResourceDimension, risk.NetworkDimension}, Window: time.Hour, Limit: 20, ThresholdAction: risk.Deny, EvidenceTTL: 15 * time.Minute, Unknown: risk.DenyUnknown, MaxCounters: 4},
		{Class: risk.StateNeutralRead, Phase: risk.BeforeReturn, Dimensions: []risk.Dimension{risk.TenantDimension, risk.SubjectOrNetworkDimension}, Window: time.Minute, Limit: 120, ThresholdAction: risk.Throttle, EvidenceTTL: time.Minute, Unknown: risk.StepUpWithIndependentFactor, MaxCounters: 2},
	}}
	for i := range pc.Profiles {
		pc.Profiles[i].RequiredSignals = []string{"status", "velocity"}
	}
	policy, err := risk.NewPolicy(pc)
	if err != nil {
		t.Fatal(err)
	}
	key, err := risk.NewCounterDigestKey(1, bytes.Repeat([]byte{213}, 32))
	if err != nil {
		t.Fatal(err)
	}
	store, err := riskpg.NewDurableCounterStore(riskpg.DurableCounterConfig{Pool: pool, Schema: schema, Namespace: "phone-recovery", Policy: policy, Keys: []risk.CounterDigestKey{key}, ReplayKey: bytes.Repeat([]byte{214}, 32), Tenants: []string{string(tenant)}, MaximumRecords: 1000, Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	now := func() time.Time { return time.Now().UTC() }
	counter, err := risk.NewCounterCoordinator(risk.CounterCoordinatorConfig{Policy: policy, Keys: []risk.CounterDigestKey{key}, Store: store, Clock: now, Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	evaluation, err := risk.NewEvaluator(risk.EvaluatorConfig{Policy: policy, Counters: &counter, Clock: now, Timeout: time.Second, Sources: []risk.Source{{Name: "status", Version: "test-native-v1", Timeout: time.Second, Read: func(_ context.Context, c risk.Context) (risk.Signal, error) {
		calls.Add(1)
		return risk.Signal{Tenant: c.Tenant, Operation: c.Operation, Attempt: c.Attempt, Name: "status", State: risk.SignalClean, Trust: risk.ServerVerified, ObservedAt: c.Now, ExpiresAt: c.Now.Add(20 * time.Second)}, nil
	}}}})
	if err != nil {
		t.Fatal(err)
	}
	cc := risk.CarrierEvaluatorConfig{Enabled: true, PolicyVersion: 3, Lifetime: 20 * time.Second, Clock: now, Timeout: time.Second}
	for _, kind := range []risk.CarrierKind{risk.SIMSwap, risk.NumberRecycling, risk.Carrier} {
		cc.Sources = append(cc.Sources, risk.CarrierSource{Kind: kind, Version: "test-native-v1", Timeout: time.Second, Read: func(_ context.Context, r risk.CarrierRequest) (risk.CarrierObservation, error) {
			calls.Add(1)
			at := now()
			return risk.CarrierObservation{Binding: r.Binding, Phase: r.Phase, Kind: kind, State: risk.CarrierNegative, ProviderVersion: "test-native-v1", ObservedAt: at, ExpiresAt: at.Add(20 * time.Second)}, nil
		}})
	}
	carrier, err := risk.NewCarrierEvaluator(cc)
	if err != nil {
		t.Fatal(err)
	}
	evidenceKey, err := risk.NewEvidenceKey(1, bytes.Repeat([]byte{215}, 32), bytes.Repeat([]byte{216}, 32))
	if err != nil {
		t.Fatal(err)
	}
	return phonePasswordRecoveryRiskConfig{Store: riskpg.Config{Schema: schema, PolicyVersion: 3, EvidenceKeys: []risk.EvidenceKey{evidenceKey}, EnvelopeKeys: map[string][]byte{"wrapping-v1": bytes.Repeat([]byte{217}, 32)}, CurrentEnvelopeKey: "wrapping-v1", UseCounters: &store, SuppressedInitiation: true}, Issuer: risk.PhoneEvidenceIssuerConfig{Evaluation: evaluation, Carrier: carrier, Clock: now, Timeout: 5 * time.Second, Keys: []risk.EvidenceKey{evidenceKey}}, Coordinator: config.Coordinator, PolicyID: "phone-recovery-risk", RetentionPolicyVersion: 1}
}

const phoneResetSuppressionProfile nativePhoneResetProfile = phoneResetModernInputRetirementProfile + 1

const phoneResetAbandonedProfile nativePhoneResetProfile = phoneResetSuppressionProfile + 1

// phoneResetAbandonedBeforeRetentionProfile loses the completion's output
// retention, so only its retained declaration (profile 4) remains.
const phoneResetAbandonedBeforeRetentionProfile nativePhoneResetProfile = phoneResetAbandonedProfile + 1

// phoneResetSuppressionInitiations counts the fresh initiations the
// suppression proof evaluates beyond the harness's eligible one.
const phoneResetSuppressionInitiations = 3

// A number without an eligible account gets the same answer as an eligible
// one: accepted on first request, the same replay, and the same journaled
// send-limited refusal and wait on a resend. Nothing is sent or stored for it.
func TestNativePhonePasswordRecoverySuppressedRequestParity(t *testing.T) {
	testNativePhonePasswordRecoveryRequest(t, false, phoneResetSuppressionProfile)
}

func installNativePhoneResetRequestSuppression(t *testing.T, ctx context.Context, pool *database.Pool) {
	t.Helper()
	provenance := kernel.PhonePasswordResetRequestPreparationProvenanceMigrationSource{Version: 540, ValidationVersion: 541}
	cutoff := kernel.PhonePasswordResetRequestPreparationProvenanceCutoffMigrationSource{Base: provenance, Version: 542}
	history, err := (kernel.PhonePasswordResetRequestSuppressionMigrationSource{Base: cutoff, Version: 543, ValidationVersion: 544, IndexVersion: 545}).Load(ctx)
	if err != nil {
		t.Fatal("load phone reset suppression history", err)
	}
	base := riskpg.ReservationMigrationSource{Base: riskpg.IssuanceIDMigrationSource{Base: riskpg.MigrationSource{Schema: "phone_reset_risk", Version: 110}, Version: 111}, Version: 112}
	risky, err := (riskpg.IssuedEvidenceSuppressionMigrationSource{Base: base, Schema: "phone_reset_risk", Version: 114, ValidationVersion: 115}).Load(ctx)
	if err != nil {
		t.Fatal("load risk suppression history", err)
	}
	var steps []migrations.Migration
	for _, step := range history {
		// The concurrent historical-input index needs the erasure columns this
		// fixture does not install; request suppression does not read it.
		if step.Version() >= 542 && step.Version() < 545 {
			steps = append(steps, step)
		}
	}
	steps = append(steps, risky[len(risky)-2:]...)
	for _, step := range steps {
		if _, err := pool.Raw().Exec(ctx, step.UpSQL()); err != nil {
			t.Fatal("install suppression phase", step.Name(), err)
		}
	}
}

func proveNativePhoneResetSuppression(t *testing.T, ctx context.Context, pool *database.Pool, config SigninConfig, numbers *phone.NumberPolicy, fresh func() *PhonePasswordResetRequestService, registeredInput phone.PasswordResetRequestRequestSpec, registered phone.PasswordResetRequestRequest) {
	t.Helper()
	if err := fresh().CheckSuppressionStorage(ctx); err != nil {
		t.Fatal("suppression storage check", err)
	}
	evaluate := func(input phone.PasswordResetRequestRequestSpec) phone.PasswordResetRequestRequestSpec {
		t.Helper()
		riskRequest, err := phone.NewPasswordResetInitiationRiskRequest(phone.PasswordResetInitiationRiskRequestSpec{TenantID: input.TenantID, CommandID: input.CommandID, IssuanceCommandID: input.RiskIssuanceCommandID, Number: input.Number, Flow: input.Flow, Caller: input.Caller, Origin: input.Origin, Network: input.Network, Device: input.Device})
		if err != nil {
			t.Fatal(err)
		}
		issued, err := fresh().EvaluatePasswordResetRequestRisk(ctx, riskRequest)
		if err != nil || issued.Outcome != risk.EvidenceCommitted || issued.Evidence.Reference.Reveal() == "" {
			t.Fatal("initiation risk", err, issued.Outcome)
		}
		input.RiskEvidence = issued.Evidence.Reference
		return input
	}
	request := func(input phone.PasswordResetRequestRequestSpec) (phone.PasswordResetRequestResult, error) {
		t.Helper()
		r, err := phone.NewPasswordResetRequestRequest(input)
		if err != nil {
			t.Fatal(err)
		}
		return fresh().RequestPasswordReset(ctx, r)
	}
	tenant := registeredInput.TenantID
	flowFor := func(e164 string, key string) phone.PasswordResetRequestRequestSpec {
		input := suppressionTestRequest(t, ctx, pool, config, numbers, tenant, e164)
		input.IdempotencyKey, _ = identity.NewIdempotencyKey([]byte(key))
		return input
	}

	// Real and decoy challenges: an absent number keeps one decoy where an
	// eligible one keeps its real challenge, so storage counts match.
	challenges := func() (real, decoys int) {
		t.Helper()
		if err := pool.Raw().QueryRow(ctx, `SELECT count(*) FILTER (WHERE NOT decoy),count(*) FILTER (WHERE decoy) FROM phone_codes.challenges`).Scan(&real, &decoys); err != nil {
			t.Fatal(err)
		}
		return real, decoys
	}
	baseReal, baseDecoys := challenges()

	// First request: both accepted, and each replays its own receipt.
	eligible, err := fresh().RequestPasswordReset(ctx, registered)
	if err != nil || eligible.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("eligible request", err, eligible.Outcome)
	}
	absentInput := evaluate(flowFor("+12025550199", "absent-first"))
	absent, err := request(absentInput)
	if err != nil || absent.Outcome != eligible.Outcome || absent.RetryAfter != eligible.RetryAfter || absent.CommandID == "" {
		t.Fatal("absent number answered differently", err, absent.Outcome, absent.RetryAfter)
	}
	if again, err := request(absentInput); err != nil || again != absent {
		t.Fatal("suppressed replay changed its receipt", err)
	}
	if real, decoys := challenges(); real != baseReal+1 || decoys != baseDecoys+1 {
		t.Fatal("eligible and absent requests did not each keep one challenge", real-baseReal, decoys-baseDecoys)
	}
	raw, _ := base64.RawURLEncoding.DecodeString(string(absent.CommandID))
	var messages, grants int
	var subject *string
	var marker *bool
	if err := pool.Raw().QueryRow(ctx, `SELECT (SELECT count(*) FROM identity.delivery_intents WHERE command_id=$1),(SELECT count(*) FROM public.capability_identity_one_use WHERE origin_command_id=$2),
 (SELECT phone_reset_request_preparation_subject_id FROM identity.request_key_mappings WHERE command_id=$1),(SELECT phone_reset_request_preparation_suppressed FROM identity.request_key_mappings WHERE command_id=$1)`, raw, string(absent.CommandID)).Scan(&messages, &grants, &subject, &marker); err != nil || messages != 0 || grants != 0 || subject != nil || marker == nil || !*marker {
		t.Fatal("suppressed request sent, granted or named a subject", err, messages, grants)
	}

	// The transport's replay probe sees each committed original under its own
	// key and body, for both numbers, and never a different body or key.
	probe := func(input phone.PasswordResetRequestRequestSpec) (bool, error) {
		t.Helper()
		riskRequest, err := phone.NewPasswordResetInitiationRiskRequest(phone.PasswordResetInitiationRiskRequestSpec{TenantID: input.TenantID, CommandID: input.CommandID, IssuanceCommandID: input.RiskIssuanceCommandID, Number: input.Number, Flow: input.Flow, Caller: input.Caller, Origin: input.Origin, Network: input.Network, Device: input.Device})
		if err != nil {
			t.Fatal(err)
		}
		return fresh().KeyedPasswordResetRequestReplay(ctx, riskRequest, input.IdempotencyKey, input.DeliveryLocales)
	}
	for name, input := range map[string]phone.PasswordResetRequestRequestSpec{"eligible": registeredInput, "absent": absentInput} {
		if replay, err := probe(input); err != nil || !replay {
			t.Fatal(name, "committed original was not a replay", err)
		}
		changed := input
		changed.Device = "different-browser"
		if replay, _ := probe(changed); replay {
			t.Fatal(name, "a different body under the same key was a replay")
		}
		unused := input
		unused.IdempotencyKey, _ = identity.NewIdempotencyKey([]byte("never-used-" + name))
		if replay, err := probe(unused); err != nil || replay {
			t.Fatal(name, "an unused key was a replay", err)
		}
	}

	// A resend inside the number's interval is refused alike, with a wait.
	limited := func(input phone.PasswordResetRequestRequestSpec) (phone.PasswordResetRequestResult, time.Duration) {
		t.Helper()
		got, err := request(input)
		refusal, ok := errors.AsType[otp.SendLimitedError](err)
		if !ok || got.Outcome != identity.CommitOutcomeNotCommitted || refusal.RetryAfter <= 0 || got.RetryAfter != refusal.RetryAfter {
			t.Fatal("resend was not a send-limited refusal", err, got.Outcome)
		}
		return got, refusal.RetryAfter
	}
	registeredAgain := evaluate(flowFor("+12025550123", "registered-second"))
	eligibleRefused, eligibleWait := limited(registeredAgain)
	if again, _ := limited(registeredAgain); again.CommandID == "" || again.CommandID != eligibleRefused.CommandID {
		t.Fatal("eligible refusal replay lost its command", again.CommandID, eligibleRefused.CommandID)
	}
	absentAgain := evaluate(flowFor("+12025550199", "absent-second"))
	absentRefused, absentWait := limited(absentAgain)
	if d := eligibleWait - absentWait; d > 2*time.Second || d < -2*time.Second {
		t.Fatal("send-limited waits differ", eligibleWait, absentWait)
	}
	if replay, err := probe(absentAgain); err != nil || replay {
		t.Fatal("a refused original was a replay", err)
	}
	if real, decoys := challenges(); real != baseReal+1 || decoys != baseDecoys+1 {
		t.Fatal("a send-limited request kept a challenge", real-baseReal, decoys-baseDecoys)
	}
	replayed, replayWait := limited(absentAgain)
	if replayed.CommandID == "" || replayed.CommandID != absentRefused.CommandID {
		t.Fatal("suppressed refusal replay lost its command", replayed.CommandID, absentRefused.CommandID)
	}
	if replayWait <= 0 || replayWait > absentWait {
		t.Fatal("suppressed refusal replay lost its wait", replayWait, absentWait)
	}

	// Evidence issued for another flow is never consumed.
	foreign := flowFor("+12025550199", "absent-foreign")
	foreign.RiskEvidence = absentAgain.RiskEvidence
	if got, err := request(foreign); err == nil || got.Outcome == identity.CommitOutcomeCommitted {
		t.Fatal("suppressed request consumed another flow's evidence", got.Outcome)
	}

	// The absent number is stored nowhere, not even hex-encoded.
	tables, err := pool.Raw().Query(ctx, `SELECT quote_ident(table_schema)||'.'||quote_ident(table_name) FROM information_schema.tables WHERE table_type='BASE TABLE' AND table_schema NOT IN ('pg_catalog','information_schema')`)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for tables.Next() {
		var name string
		if err := tables.Scan(&name); err != nil {
			t.Fatal(err)
		}
		names = append(names, name)
	}
	tables.Close()
	for _, name := range names {
		var leaked bool
		if err := pool.Raw().QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM `+name+` t WHERE position('2025550199' in t::text)>0 OR position(encode(convert_to('+12025550199','UTF8'),'hex') in t::text)>0)`).Scan(&leaked); err != nil || leaked {
			t.Fatal("absent number stored in", name, err)
		}
	}
}

// Suppression needs all three opt-ins, and a deployment without both
// suppression migrations refuses to start.
func proveNativePhoneResetSuppressionStartup(t *testing.T, ctx context.Context, pool *database.Pool, primary *SigninService, numbers *phone.NumberPolicy, c PhonePasswordResetRequestConfig, keys *keyring.Provider) {
	t.Helper()
	for name, change := range map[string]func(*PhonePasswordResetRequestConfig){
		"without suppression":   func(c *PhonePasswordResetRequestConfig) { c.Suppression = false },
		"without kernel opt-in": func(c *PhonePasswordResetRequestConfig) { c.RequestKeys.PhonePasswordResetRequestSuppression = false },
		"without risk opt-in":   func(c *PhonePasswordResetRequestConfig) { c.Risk.Store.SuppressedInitiation = false },
		"suppression without both": func(c *PhonePasswordResetRequestConfig) {
			c.RequestKeys.PhonePasswordResetRequestSuppression, c.Risk.Store.SuppressedInitiation = false, false
		},
	} {
		mismatch := c
		change(&mismatch)
		if _, err := NewPhonePasswordResetRequestService(primary, numbers, mismatch, keys); err == nil {
			t.Fatal("suppression flags admitted", name)
		}
	}
	service, err := NewPhonePasswordResetRequestService(primary, numbers, c, keys)
	if err != nil {
		t.Fatal(err)
	}
	if err := service.CheckSuppressionStorage(ctx); err == nil {
		t.Fatal("unmigrated suppression storage passed the startup check")
	}
	installNativePhoneResetRequestSuppression(t, ctx, pool)
	if err := service.CheckSuppressionStorage(ctx); err != nil {
		t.Fatal("migrated suppression storage refused", err)
	}
}
