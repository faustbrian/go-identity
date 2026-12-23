//go:build integration

package postgres

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"reflect"
	"testing"
	"time"

	"github.com/faustbrian/go-audit"
	bearerauth "github.com/faustbrian/go-authentication/v2"
	auth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/oauth"
	"github.com/faustbrian/go-identity/password"
	passwordpg "github.com/faustbrian/go-identity/password/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/risk"
	riskpg "github.com/faustbrian/go-identity/risk/postgres"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	primitive "github.com/faustbrian/go-password/v2"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
)

// The HTTPS provider and HIBP response are controlled external boundaries. Both
// OAuth sessions, the fresh signed producer proof, consuming bridge, HIBP policy,
// password owner, counters, verifier, audit and lifecycle persistence are native.
func TestReauthenticationNativeFirstPasswordCommitsOriginalProofAndVerifier(t *testing.T) {
	f := reauthenticationNativeFixture(t)
	ctx := f.ctx
	sibling := reauthenticationFirstPasswordSibling(t, f)
	if sibling.SessionID == f.source.SessionID || sibling.UserID != f.source.UserID {
		t.Fatal("genuine sibling did not preserve the same user and distinct session")
	}
	before := reauthenticationFirstPasswordSessions(t, f)
	reauthenticationInstall(t, ctx, f.pool, passwordpg.MigrationSource{}, 1)
	reauthenticationInstall(t, ctx, f.pool, ReauthenticationConsumptionMigrationSource{Schema: f.config.Schema, Version: 100, ValidationVersion: 101}, 100)
	producerConfig := f.config
	producerConfig.RetainFirstPasswordOrigin = true
	producer, err := NewReauthenticationService(f.pool, producerConfig)
	if err != nil {
		t.Fatal("select original first-password producer", err)
	}
	start, err := producer.Start(ctx, f.startRequest(t, "native-first-password-original"))
	if err != nil {
		t.Fatal("start fresh first-password reauthentication", err)
	}
	callback := f.callback(t, start, "fresh")
	defer callback.Input.Destroy()
	proof, err := producer.Callback(ctx, callback)
	if err != nil || proof.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("commit genuine original signed proof", err)
	}
	observedProof, err := producer.LookupFirstPasswordReauthentication(ctx, f.source.TenantID, f.source.UserID, f.source.SessionID, proof.Proof.Proof.ID)
	if err != nil || observedProof.Proof != proof.Proof {
		t.Fatal("scoped browser lookup lost genuine original signed metadata", err)
	}
	for _, scope := range []struct {
		tenant  identity.TenantID
		user    identity.UserID
		session string
	}{
		{"different-tenant", f.source.UserID, f.source.SessionID},
		{f.source.TenantID, "different-user", f.source.SessionID},
		{f.source.TenantID, f.source.UserID, "different-session"},
	} {
		if _, err := producer.LookupFirstPasswordReauthentication(ctx, scope.tenant, scope.user, scope.session, proof.Proof.Proof.ID); !errors.Is(err, auth.ErrInvalidProof) {
			t.Fatal("scoped lookup accepted different original browser ownership", err)
		}
	}
	if _, err := f.service.LookupFirstPasswordReauthentication(ctx, f.source.TenantID, f.source.UserID, f.source.SessionID, proof.Proof.Proof.ID); !errors.Is(err, auth.ErrInvalidProof) {
		t.Fatal("unselected first-password lookup exposed retained metadata", err)
	}
	callbackID, _ := base64.RawURLEncoding.Strict().DecodeString(string(proof.Proof.Proof.ID))
	var lookupPlan []byte
	if err := f.pool.Raw().QueryRow(ctx, "EXPLAIN (ANALYZE,BUFFERS,FORMAT JSON) "+firstPasswordLookupSQL(producerConfig.Schema), string(proof.Proof.Proof.ID), string(f.source.TenantID), string(f.source.UserID), f.source.SessionID, callbackID, maximumOAuthReauthenticationRecordBytes).Scan(&lookupPlan); err != nil {
		t.Fatal("explain exact native scoped lookup with real bindings", err)
	}
	var plan []struct {
		Plan struct {
			Rows float64 `json:"Actual Rows"`
		}
	}
	if json.Unmarshal(lookupPlan, &plan) != nil || len(plan) != 1 || plan[0].Plan.Rows != 1 {
		t.Fatal("scoped native lookup did not retain one exact committed original")
	}
	t.Logf("genuine scoped lookup instrumented plan (fixture population, not production-scale/cold-cache/contention proof): %s", lookupPlan)
	providerCalls := f.provider.calls.Load()
	policy := reauthenticationFirstPasswordRiskPolicy(t)
	counterConfig := f.config.Counters
	counterPolicy := *counterConfig.CommandCounters
	counterPolicy.Policy = policy
	counterConfig.CommandCounters = &counterPolicy
	counters, err := riskpg.NewRepository(counterConfig)
	if err != nil {
		t.Fatal("compose native first-password counters", err)
	}
	cryptoPolicy, err := primitive.NewPolicy(primitive.PolicyConfig{Algorithm: primitive.Argon2id,
		Argon2id: primitive.Argon2idParameters{Version: 19, Time: 1, MemoryKiB: 8, Parallelism: 1, SaltLength: 8, OutputLength: 16},
		Limits:   primitive.Limits{PasswordBytes: 128, EncodedHashBytes: 256, Argon2Time: 2, MemoryKiB: 16, Parallelism: 1, SaltBytes: 16, OutputBytes: 32, BcryptCost: 4, Concurrent: 2, Queue: 2}})
	if err != nil {
		t.Fatal(err)
	}
	crypto, err := primitive.New(cryptoPolicy)
	if err != nil {
		t.Fatal(err)
	}
	dummy, err := crypto.Hash(ctx, []byte("native-first-password-dummy"))
	if err != nil {
		t.Fatal("prepare exact dummy verifier", err)
	}
	coordinator := f.config.Coordinator
	snapshot, err := authorization.NewSnapshot(9, authorization.DenyOverrides, authorization.PolicyDefinition{ID: oneTapStartPolicy, Revision: 9, Evaluator: reauthenticationFirstPasswordApplicationPolicy{}})
	if err != nil {
		t.Fatal(err)
	}
	engine, err := authorization.NewEngine(snapshot)
	if err != nil {
		t.Fatal(err)
	}
	decisionService, err := authorization.NewDecisionService(engine)
	if err != nil {
		t.Fatal(err)
	}
	query := kernel.CommandQueryPolicy{Authorization: decisionService, Clock: clock.System{}, PolicyVersion: 9}
	coordinator.AdmissionPolicy, coordinator.QueryPolicy = &query, &query
	// The password owner bounds its coordinator by its 10s repository limit.
	coordinator.MaximumDuration = fixtureStepDeadline
	screened := 0
	owner, err := passwordpg.NewOAuthFirstPasswordService(f.pool, passwordpg.OAuthFirstPasswordConfig{
		Repository: passwordpg.Config{MaximumDuration: fixtureStepDeadline, HashPolicy: cryptoPolicy}, Coordinator: coordinator,
		Session: f.config.Session, CSRFKeys: f.config.CSRFKeys, Proofs: producer, Counters: counters,
		CredentialID: "native-initial-password", PolicyID: oneTapStartPolicy, Origin: oneTapStartOrigin, MaximumAge: time.Minute,
		Screening: password.HashPreparationConfig{Primitive: crypto, MinimumBytes: 8, MaximumBytes: 128, Timeout: time.Second, DummyHash: dummy, Policy: policy, Now: time.Now,
			Collect: func(ctx context.Context, scope risk.Context, candidate primitive.Secret) ([]risk.Signal, error) {
				if scope.Tenant != string(f.source.TenantID) || scope.Operation != "identity.password.set" || candidate.Len() == 0 {
					t.Fatal("screening lost exact candidate/action scope")
				}
				screened++
				hibp, err := policy.PasswordSignal(ctx, scope, risk.PasswordObservation{ObservedAt: scope.Now, CheckedAt: scope.Now, ValidUntil: scope.Now.Add(time.Hour)})
				if err != nil {
					return nil, err
				}
				status := risk.Signal{Tenant: scope.Tenant, Operation: scope.Operation, Attempt: scope.Attempt, Name: "status", State: risk.SignalClean, Trust: risk.ServerVerified, ObservedAt: scope.Now, ExpiresAt: scope.Now.Add(30 * time.Second)}
				return []risk.Signal{status, hibp}, nil
			}},
	})
	if err != nil {
		t.Fatal("compose actual native password consumer", err)
	}
	const passwordBytes = " original OAuth password with spaces "
	candidate, err := primitive.NewSecret([]byte(passwordBytes))
	if err != nil {
		t.Fatal(err)
	}
	defer candidate.Destroy()
	commandID, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	request := passwordpg.OAuthFirstPasswordRequest{TenantID: f.source.TenantID, UserID: f.source.UserID, CommandID: commandID,
		Session: f.bearer, CSRFToken: f.csrf, Proof: proof.Proof, Password: candidate, Caller: f.caller("identity.password.set"), Origin: oneTapStartOrigin, Network: "192.0.2.19"}
	reauthenticationFirstPasswordRollback(t, f, owner, request)
	if screened != 1 || reauthenticationFirstPasswordSessions(t, f) != before || f.provider.calls.Load() != providerCalls {
		t.Fatal("late rollback changed sessions, renewed provider exchange or skipped original screening")
	}
	requestKeys, err := kernel.NewRequestKeyConfig("native-oauth-first-password", [32]byte{151}, query)
	if err != nil {
		t.Fatal(err)
	}
	keyedConfig, err := passwordpg.NewKeyedOAuthFirstPasswordConfig(requestKeys, [32]byte{152}, "first-password-correlation")
	if err != nil {
		t.Fatal(err)
	}
	envelopeKeys, err := keyring.New(map[string][]byte{"first-password-correlation": bytes.Repeat([]byte{153}, 32)})
	if err != nil {
		t.Fatal(err)
	}
	keyed, err := passwordpg.NewKeyedOAuthFirstPasswordService(owner, keyedConfig, envelopeKeys)
	if err != nil {
		t.Fatal("compose actual prepared-key native password owner", err)
	}
	idempotencyKey, err := identity.NewIdempotencyKey([]byte("native-oauth-first-password-exact-retry"))
	if err != nil {
		t.Fatal(err)
	}
	keyedRequest := passwordpg.KeyedOAuthFirstPasswordRequest{TenantID: request.TenantID, UserID: request.UserID, Session: request.Session,
		CSRFToken: request.CSRFToken, Proof: request.Proof, Password: request.Password, Caller: request.Caller, Origin: request.Origin, Network: request.Network, IdempotencyKey: idempotencyKey}
	result, err := keyed.Set(ctx, keyedRequest)
	if err != nil || result.CommandID == "" || result.CommandID == request.CommandID || result.Outcome != identity.CommitOutcomeCommitted || result.CredentialVersion != 1 {
		t.Fatal("original OAuth proof did not commit initial native password", result.Outcome, err)
	}
	commandID = result.CommandID
	if screened != 2 || f.provider.calls.Load() != providerCalls {
		t.Fatal("password consumer omitted HIBP or re-exchanged the provider code")
	}
	var encoded string
	if err := f.pool.Raw().QueryRow(ctx, `SELECT encoded_hash FROM identity_password.credentials WHERE tenant_id=$1 AND user_id=$2 AND credential_id='native-initial-password' AND version=1`, string(f.source.TenantID), string(f.source.UserID)).Scan(&encoded); err != nil {
		t.Fatal("read actual persisted version-one verifier", err)
	}
	match, err := crypto.Verify(ctx, []byte(passwordBytes), encoded)
	if err != nil || !match.Match() {
		t.Fatal("persisted native verifier rejected the exact new password")
	}
	reauthenticationFirstPasswordEffects(t, f, proof.Proof.Proof.ID, commandID)
	consumedProof, err := producer.LookupFirstPasswordReauthentication(ctx, f.source.TenantID, f.source.UserID, f.source.SessionID, proof.Proof.Proof.ID)
	if err != nil || !reflect.DeepEqual(consumedProof, observedProof) {
		t.Fatal("scoped lookup consumed, renewed or lost original signed metadata after native commitment", err)
	}
	repeated, err := keyed.Set(ctx, keyedRequest)
	if err != nil || repeated != result || screened != 2 || f.provider.calls.Load() != providerCalls {
		t.Fatal("exact prepared-key retry changed original metadata or repeated screening/provider work", err)
	}
	retriedProof, err := producer.LookupFirstPasswordReauthentication(ctx, f.source.TenantID, f.source.UserID, f.source.SessionID, proof.Proof.Proof.ID)
	if err != nil || !reflect.DeepEqual(retriedProof, observedProof) {
		t.Fatal("exact native retry changed original scoped proof clocks or signature", err)
	}
	reauthenticationFirstPasswordEffects(t, f, proof.Proof.Proof.ID, commandID)
	changedCandidate, err := primitive.NewSecret([]byte(" another OAuth password with spaces "))
	if err != nil {
		t.Fatal(err)
	}
	defer changedCandidate.Destroy()
	changedRequest := keyedRequest
	changedRequest.Password = changedCandidate
	if changed, err := keyed.Set(ctx, changedRequest); err == nil || changed.Outcome != identity.CommitOutcomeConflict || changed.CredentialVersion != 0 || screened != 2 || f.provider.calls.Load() != providerCalls {
		t.Fatal("changed password under the original key reached native screening/provider work or escaped conflict", err)
	}
	queryScope := identity.RecoveryQuery{CommandID: commandID, TenantID: f.source.TenantID, UserID: f.source.UserID, ActorID: identity.ActorID(f.source.UserID), ActorKind: authorization.SubjectUser, OperationID: "identity.password.set", RecordID: "native-initial-password"}
	recovered, err := keyed.Recover(ctx, queryScope, request.Caller)
	if err != nil || recovered != result || screened != 2 || f.provider.calls.Load() != providerCalls {
		t.Fatal("secret-free recovery changed the receipt or repeated external work", err)
	}
	duplicate := request
	duplicate.CommandID, err = identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	if repeated, err := owner.Set(ctx, duplicate); err == nil || repeated.Outcome == identity.CommitOutcomeCommitted || repeated.CredentialVersion != 0 {
		t.Fatal("the consumed proof replaced or created another password")
	}
	reauthenticationFirstPasswordEffects(t, f, proof.Proof.Proof.ID, commandID)
	if after := reauthenticationFirstPasswordSessions(t, f); after != before {
		t.Fatal("initial password changed original/sibling sessions, families or user security epochs")
	}
	if f.provider.calls.Load() != providerCalls {
		t.Fatal("recovery or denied duplicate re-exchanged the provider code")
	}
	f.assertUnchangedSource(t)
}

func reauthenticationFirstPasswordRollback(t *testing.T, f *reauthenticationNative, owner *passwordpg.OAuthFirstPasswordService, request passwordpg.OAuthFirstPasswordRequest) {
	t.Helper()
	// This is the existing fixture-owned late persistence-failure pattern. The
	// sequence survives SQL rollback and proves the real selected event was reached.
	if _, err := f.pool.Raw().Exec(f.ctx, `CREATE SEQUENCE onetap_oauth.first_password_outbox_failure;
 CREATE FUNCTION onetap_oauth.reject_first_password_outbox() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
 PERFORM nextval('onetap_oauth.first_password_outbox_failure');
 RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='fixture initial password outbox failure'; END $$;
 CREATE TRIGGER first_password_outbox_failure BEFORE INSERT ON public.outbox_messages
 FOR EACH ROW WHEN (NEW.topic='password.set.v1')
 EXECUTE FUNCTION onetap_oauth.reject_first_password_outbox()`); err != nil {
		t.Fatal("install ordinary fixture-owned selected outbox failure", err)
	}
	result, err := owner.Set(f.ctx, request)
	if err == nil || result.CommandID != request.CommandID || result.Outcome != identity.CommitOutcomeNotCommitted || result.CredentialVersion != 0 {
		t.Fatal("late native persistence failure did not report rollback", result.Outcome, err)
	}
	command, err := base64.RawURLEncoding.Strict().DecodeString(string(request.CommandID))
	if err != nil {
		t.Fatal(err)
	}
	var fired, unused bool
	var references, material, events, eventMessages, auditRows int
	err = f.pool.Raw().QueryRow(f.ctx, `SELECT
 (SELECT is_called FROM onetap_oauth.first_password_outbox_failure),
 (SELECT consumed_command_id IS NULL AND consumed_purpose IS NULL AND consumed_at IS NULL FROM onetap_oauth.reauthentication_records WHERE proof_id=$1),
 (SELECT count(*) FROM identity.credential_references WHERE tenant_id=$2 AND user_id=$3 AND kind=1),
 (SELECT count(*) FROM identity_password.credentials WHERE tenant_id=$2 AND user_id=$3),
 (SELECT count(*) FROM public.identity_outbox_bindings WHERE tenant_id=$2 AND command_id=$4),
 (SELECT count(*) FROM public.outbox_messages WHERE topic='password.set.v1'),
 (SELECT count(*) FROM audit.identity_command_bindings WHERE tenant_id=$2 AND command_id=$4)`, string(request.Proof.Proof.ID), string(request.TenantID), string(request.UserID), command).Scan(&fired, &unused, &references, &material, &events, &eventMessages, &auditRows)
	if err != nil || !fired || !unused || references != 0 || material != 0 || events != 0 || eventMessages != 0 || auditRows != 1 {
		t.Fatal("late rollback retained proof consumption, initial credential/material or success effects", fired, unused, references, material, events, eventMessages, auditRows, err)
	}
	// Abort retains the required terminal failure audit in a separate transaction,
	// not the provisional success audit that shared the failed protected Work.
	var wire []byte
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT a.canonical_record FROM audit.records a JOIN audit.identity_command_bindings b ON b.event_id=a.record_id WHERE b.tenant_id=$1 AND b.command_id=$2`, string(request.TenantID), command).Scan(&wire); err != nil {
		t.Fatal("read required original no-change failure audit", err)
	}
	record, err := audit.ParseCanonicalJSON(wire, audit.DefaultLimits())
	if err != nil || record.Outcome() != audit.OutcomeFailed || !record.Changes().NoChange() || record.Attributes()["aggregate.before_version"] != "0" || record.Attributes()["aggregate.after_version"] != "0" {
		t.Fatal("rolled-back success audit survived or terminal failure audit claimed a mutation", err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `DROP TRIGGER first_password_outbox_failure ON public.outbox_messages`); err != nil {
		t.Fatal("remove fixture fault before fresh-command same-proof submission", err)
	}
}

type reauthenticationFirstPasswordApplicationPolicy struct{}

func (reauthenticationFirstPasswordApplicationPolicy) Evaluate(ctx context.Context, r authorization.Request) (authorization.Decision, error) {
	if err := ctx.Err(); err != nil {
		return authorization.Decision{}, err
	}
	if r.Tenant == oneTapStartTenant && r.Subject.Kind == authorization.SubjectUser && r.Subject.ID == "onetap-user" && r.Action == "identity.password.set" && (r.Resource.Type == "identity.user" && r.Resource.ID == "onetap-user" || r.Resource.Type == "identity.command" || r.Resource.Type == "identity.request-admission" && r.Resource.ID == "identity.password.set") {
		return authorization.Decision{Outcome: authorization.Allow}, nil
	}
	return (reauthenticationApplicationPolicy{}).Evaluate(ctx, r)
}

func reauthenticationFirstPasswordRiskPolicy(t *testing.T) risk.Policy {
	t.Helper()
	policy, err := risk.NewPolicy(risk.PolicyConfig{Version: 3, HIBP: risk.HIBPPolicy{CacheTTL: time.Hour, Operations: []risk.Action{"identity.password.set"}},
		Limits: risk.VelocityLimits{MaxDimensions: 4, MaxCounters: 16, MaxWindow: time.Hour, MaxLimit: 120, KeyBytes: 64, RetryAfterMax: time.Hour}, Profiles: []risk.Profile{
			{Class: risk.Authentication, Phase: risk.BeforeCredential, Dimensions: []risk.Dimension{risk.TenantDimension, risk.NetworkDimension, risk.DeviceDimension, risk.IdentifierDimension}, Window: 5 * time.Minute, Limit: 10, ThresholdAction: risk.Throttle, EvidenceTTL: 5 * time.Minute, Unknown: risk.DenyUnknown, MaxCounters: 4, RequiredSignals: []string{"status", "velocity"}},
			{Class: risk.CredentialMutation, Phase: risk.ReserveWithCommand, Dimensions: []risk.Dimension{risk.TenantDimension, risk.SubjectDimension, risk.SessionDimension, risk.NetworkDimension}, Window: 15 * time.Minute, Limit: 5, ThresholdAction: risk.Deny, EvidenceTTL: 15 * time.Minute, Unknown: risk.DenyUnknown, MaxCounters: 4, RequiredSignals: []string{"status", "velocity"}},
			{Class: risk.Privileged, Phase: risk.ReserveWithCommand, Dimensions: []risk.Dimension{risk.TenantDimension, risk.ActorDimension, risk.ResourceDimension, risk.NetworkDimension}, Window: time.Hour, Limit: 20, ThresholdAction: risk.Deny, EvidenceTTL: 15 * time.Minute, Unknown: risk.DenyUnknown, MaxCounters: 4, RequiredSignals: []string{"status", "velocity"}},
			{Class: risk.StateNeutralRead, Phase: risk.BeforeReturn, Dimensions: []risk.Dimension{risk.TenantDimension, risk.SubjectOrNetworkDimension}, Window: time.Minute, Limit: 120, ThresholdAction: risk.Throttle, EvidenceTTL: time.Minute, Unknown: risk.StepUpWithIndependentFactor, MaxCounters: 2, RequiredSignals: []string{"status", "velocity"}},
		}})
	if err != nil {
		t.Fatal("native password HIBP/counter profile", err)
	}
	return policy
}

func reauthenticationFirstPasswordEffects(t *testing.T, f *reauthenticationNative, proofID auth.ProofID, command identity.CommandID) {
	t.Helper()
	id, err := base64.RawURLEncoding.Strict().DecodeString(string(command))
	if err != nil {
		t.Fatal(err)
	}
	var marks, references, material, audits, events, charges int
	err = f.pool.Raw().QueryRow(f.ctx, `SELECT
 (SELECT count(*) FROM onetap_oauth.reauthentication_records WHERE proof_id=$1 AND consumed_command_id=$2 AND consumed_purpose='identity.password.set' AND consumed_at IS NOT NULL),
 (SELECT count(*) FROM identity.credential_references WHERE tenant_id=$3 AND user_id=$4 AND kind=1 AND owner='identity/password' AND version=1 AND enabled),
 (SELECT count(*) FROM identity_password.credentials WHERE tenant_id=$3 AND user_id=$4 AND credential_id='native-initial-password' AND version=1),
 (SELECT count(*) FROM audit.identity_command_bindings WHERE tenant_id=$3 AND command_id=$2),
 (SELECT count(*) FROM public.identity_outbox_bindings b JOIN public.outbox_messages m ON m.id=b.effect_id WHERE b.tenant_id=$3 AND b.command_id=$2 AND m.topic='password.set.v1'),
 (SELECT count(*) FROM reauthentication_risk.counter_charges WHERE tenant_id=$3 AND command_id=$2 AND operation='identity.password.set' AND allowed)`, string(proofID), id, string(f.source.TenantID), string(f.source.UserID)).Scan(&marks, &references, &material, &audits, &events, &charges)
	if err != nil || marks != 1 || references != 1 || material != 1 || audits != 1 || events != 1 || charges != 1 {
		t.Fatal("one-use proof, initial material, counted audit and lifecycle did not commit exactly once", marks, references, material, audits, events, charges, err)
	}
}

func reauthenticationFirstPasswordSessions(t *testing.T, f *reauthenticationNative) [3]string {
	t.Helper()
	var snapshot [3]string
	var active int
	err := f.pool.Raw().QueryRow(f.ctx, `SELECT
 (SELECT jsonb_agg(to_jsonb(s) ORDER BY s.session_id)::text FROM onetap_sessions.sessions s WHERE tenant_id=$1 AND user_id=$2),
 (SELECT jsonb_agg(to_jsonb(f) ORDER BY f.family_id)::text FROM onetap_sessions.families f WHERE tenant_id=$1 AND user_id=$2),
 (SELECT jsonb_build_array(version,authority_version,identifier_version,credential_version)::text FROM identity.users WHERE tenant_id=$1 AND user_id=$2),
 (SELECT count(*) FROM onetap_sessions.sessions WHERE tenant_id=$1 AND user_id=$2 AND state='active')`, string(f.source.TenantID), string(f.source.UserID)).Scan(&snapshot[0], &snapshot[1], &snapshot[2], &active)
	if err != nil || active != 2 {
		t.Fatal("original and sibling session snapshot unavailable", active, err)
	}
	return snapshot
}

// Produce the sibling through the same actual preauth -> generic S256 code ->
// native completion path as the original fixture, never by copying session rows.
func reauthenticationFirstPasswordSibling(t *testing.T, f *reauthenticationNative) session.SessionSpec {
	t.Helper()
	ctx, c := f.ctx, f.config
	_, custody, _ := reauthenticationRiskFixture(t, f.pool)
	flowKey, err := session.NewDigestKey(1, bytes.Repeat([]byte{131}, 32))
	if err != nil {
		t.Fatal(err)
	}
	owner, err := NewSigninService(f.pool, SigninServiceConfig{Schema: c.Schema, ConfigurationID: "generic-sibling", PolicyID: c.PolicyID, GlobalAuthorityID: c.Session.Profile.GlobalAuthorityID, Origin: c.Origin, Providers: []oauth.Provider{f.provider.provider}, CallbackAllowlist: []string{c.Origin + "/complete", c.Origin + "/failed"}, Session: c.Session.Repository, FlowKeys: []session.DigestKey{flowKey}, Risk: custody, Coordinator: c.Coordinator, Capability: c.Capability, CapabilityPreparation: c.CapabilityPreparation, MaximumDuration: fixtureServiceDeadline, StateLifetime: 5 * time.Minute, AuditRetentionPolicyVersion: 1, IntentKey: [32]byte{132}, CurrentStateKeyVersion: 1, StateKeys: map[uint32][32]byte{1: {133}}, CurrentPKCEKeyVersion: 1, PKCECommitmentKeys: map[uint32][32]byte{1: {134}}, CurrentEnvelopeKey: c.CurrentEnvelopeKey, EnvelopeKeys: c.EnvelopeKeys})
	if err != nil {
		t.Fatal("compose genuine sibling RP", err)
	}
	flowCookie, err := session.NewCookiePolicy(session.CookieConfig{Name: "__Host-identity_flow", SameSite: http.SameSiteLaxMode})
	if err != nil {
		t.Fatal(err)
	}
	executor, err := sessionpg.NewPreAuthIssueExecutor(f.pool, sessionpg.PreAuthIssueExecutorConfig{Repository: c.Session.Repository, Coordinator: c.Coordinator, Authorization: c.Coordinator.AdmissionPolicy.Authorization, Clock: clock.System{}, ActorID: oneTapStartActor, Action: "identity.oauth.callback", Origin: c.Origin, CallbackURL: c.Origin + "/complete", PolicyID: c.PolicyID, PolicyVersion: 9, AuditRetentionVersion: 1})
	if err != nil {
		t.Fatal(err)
	}
	issuer, err := session.NewPreAuthIssuer(executor, session.PreAuthIssuerConfig{ActorID: oneTapStartActor, Action: "identity.oauth.callback", Origin: c.Origin, CallbackURL: c.Origin + "/complete", PolicyID: c.PolicyID, PolicyVersion: 9, Clock: clock.System{}, MaximumDuration: fixtureStepDeadline, FlowTTL: 5 * time.Minute, LookupKey: flowKey, TokenSize: 32, Cookie: flowCookie})
	if err != nil {
		t.Fatal(err)
	}
	remember, err := session.ResolveRememberPolicy(session.PersistentSession, session.LifetimeConfig{Default: session.BrowserSession, AbsoluteTTL: time.Hour, IdleTTL: 30 * time.Minute, RefreshAfter: time.Minute, FreshFor: 15 * time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	id, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	prepared, err := issuer.Prepare(session.PreAuthPrepareInput{CommandID: id, TenantID: f.source.TenantID, CorrelationID: string(id), Remember: remember})
	if err != nil {
		t.Fatal(err)
	}
	browser, err := issuer.Issue(ctx, prepared)
	if err != nil || browser.CommitOutcome != identity.CommitOutcomeCommitted {
		t.Fatal("issue genuine sibling browser", err)
	}
	flow, err := browser.Flow.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	cookie, err := browser.Token.Reveal()
	if err != nil {
		t.Fatal(err)
	}
	key, err := identity.NewIdempotencyKey([]byte("native-first-password-sibling"))
	if err != nil {
		t.Fatal(err)
	}
	callback, err := oauth.NewValidatedCallbackURL(c.Origin+"/complete", owner.config.CallbackAllowlist)
	if err != nil {
		t.Fatal(err)
	}
	failure, err := oauth.NewValidatedCallbackURL(c.Origin+"/failed", owner.config.CallbackAllowlist)
	if err != nil {
		t.Fatal(err)
	}
	scopes, err := oauth.NewScopeSet(f.provider.provider.Profile().Scopes)
	if err != nil {
		t.Fatal(err)
	}
	caller := authorization.DecisionContext{PolicyRevision: 9, CorrelationID: string(id), Request: authorization.Request{Tenant: authorization.TenantID(f.source.TenantID), Subject: authorization.Subject{Kind: authorization.SubjectServiceAccount, ID: oneTapStartActor}, Action: "identity.oauth.signin-start", Resource: authorization.Resource{Type: "identity.anonymous-flow", ID: authorization.ResourceID(flow.Binding.ID)}}}
	request := oauth.SigninStartRequest{TenantID: f.source.TenantID, FlowID: flow.Binding.ID, FlowCookie: bearerauth.NewBearerCredential(cookie), Provider: "generic", Callback: callback, ErrorCallback: failure, Scopes: scopes, SignupDisabled: true, IdempotencyKey: key, Remember: remember, Caller: caller, Origin: c.Origin, Network: "192.0.2.19", Device: "native-generic-sibling-device"}
	started, err := owner.SigninStart(ctx, request)
	if err != nil {
		t.Fatal("start genuine sibling sign-in", err)
	}
	input := f.provider.input(t, started.RedirectURI.String(), "source")
	defer input.Destroy()
	profile := f.provider.provider.Profile()
	var rawQuery string
	if err := input.Use(ctx, func(_ context.Context, code, state []byte) error {
		rawQuery = url.Values{"code": {string(code)}, "state": {string(state)}, "iss": {profile.Issuer}}.Encode()
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	parsed, err := oauth.ParseQueryCallback(ctx, rawQuery, profile)
	if err != nil {
		t.Fatal(err)
	}
	defer parsed.Destroy()
	sessionCookie, err := session.NewCookiePolicy(session.CookieConfig{Name: "__Host-identity", SameSite: http.SameSiteLaxMode})
	if err != nil {
		t.Fatal(err)
	}
	completion, err := NewSigninCompletionService(owner, SigninCompletionConfig{ConfigurationID: "generic-sibling-session", PolicyNamespace: "users", Audience: "identity", Issuer: session.IssuerConfig{Clock: clock.System{}, MaximumDuration: fixtureStepDeadline, LookupKey: c.Session.Validation.LookupKeys[0], TokenSize: 32, Cookie: sessionCookie}, CSRF: c.CSRFKeys[0]})
	if err != nil {
		t.Fatal(err)
	}
	result, err := completion.Callback(ctx, oauth.SigninCallbackRequest{TenantID: request.TenantID, FlowCookie: request.FlowCookie, Callback: parsed, Origin: request.Origin, Network: request.Network, Device: request.Device})
	if err != nil || result.Session.CommitOutcome != identity.CommitOutcomeCommitted {
		t.Fatal("commit genuine sibling session", err)
	}
	spec, err := result.Session.Session.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	return spec
}
