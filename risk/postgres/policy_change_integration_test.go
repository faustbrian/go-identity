//go:build integration

package postgres

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-audit"
	auditpg "github.com/faustbrian/go-audit/postgres"
	"github.com/faustbrian/go-authorization/v3"
	authority "github.com/faustbrian/go-authorization/v3/postgres"
	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/risk"
	migrations "github.com/faustbrian/go-migrations/v3"
	database "github.com/faustbrian/go-postgres"
	identityoutbox "github.com/faustbrian/go-transactional-outbox/postgres/identity"
)

func installRiskPolicySources(t *testing.T, ctx context.Context, pool *database.Pool, sources ...migrations.Source) {
	t.Helper()
	for _, source := range sources {
		history, err := source.Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, migration := range history {
			tx, err := pool.Raw().Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if _, err = tx.Exec(ctx, migration.UpSQL()); err != nil {
				_ = tx.Rollback(ctx)
				t.Fatal("selected risk policy installation", migration.Name(), err)
			}
			if err := tx.Commit(ctx); err != nil {
				t.Fatal(err)
			}
		}
	}
}

func riskPolicyProductionFixture(t *testing.T, ctx context.Context) (*database.Pool, *RiskPolicyChangeExecutor, RiskPolicyChangeExecutorConfig, *riskPolicyQueryTrace) {
	t.Helper()
	pool, site := siteFixture(t, ctx, true)
	pool, trace := riskPolicyTracePool(t, ctx, pool)
	cfg := policyChangeConfig(t)
	cfg.TenantID, cfg.PolicyID, cfg.PolicyVersion = site.TenantID, site.PolicyID, site.PolicyVersion
	reservation, err := (ReservationMigrationSource{Base: IssuanceIDMigrationSource{Base: MigrationSource{Schema: cfg.Schema, Version: 20}, Version: 21}, Version: 22}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	installRiskPolicySources(t, ctx, pool, issuanceHistory(reservation[1:]), RiskPolicyMigrationSource{Schema: cfg.Schema, Version: 90}, RiskPolicyProvisioningSource{Config: cfg, Version: 91}, DurableCounterMigrationSource{Schema: cfg.Schema, Version: 92})
	if _, err := pool.Raw().Exec(ctx, `CREATE TABLE public.risk_use_effects(command_id text PRIMARY KEY)`); err != nil {
		t.Fatal(err)
	}
	a, err := NewRiskPolicyChangeAuthority(cfg)
	if err != nil {
		t.Fatal(err)
	}
	caller := authorization.DecisionContext{PolicyRevision: authorization.Revision(cfg.PolicyVersion), Request: authorization.Request{Subject: authorization.Subject{Kind: authorization.SubjectServiceAccount, ID: "BQUFBQUFBQUFBQUFBQUFBQ"}, Tenant: authorization.TenantID(cfg.TenantID), Action: authorization.Action(identity.RiskPolicyChangeOperation().OperationID), Resource: authorization.Resource{Type: kernel.RiskPolicyResource, ID: authorization.ResourceID(cfg.RiskPolicyID)}}}
	tx, err := pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := authority.InitializeAuthority(ctx, tx, authority.AuthorityScope{TenantID: caller.Request.Tenant, PolicyNamespace: cfg.AuthorityNamespace, SubjectID: caller.Request.Subject.ID}, time.Second); err != nil {
		_ = tx.Rollback(ctx)
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	audits, err := auditpg.NewIdentityContributor(auditpg.Config{})
	if err != nil {
		t.Fatal(err)
	}
	outbox, err := identityoutbox.NewContributor()
	if err != nil {
		t.Fatal(err)
	}
	query := &kernel.CommandQueryPolicy{Clock: clock.System{}, PolicyVersion: cfg.PolicyVersion, Authorization: siteFixturePolicy{caller: caller}}
	config := RiskPolicyChangeExecutorConfig{Pool: pool, Authority: a, Audit: audits, Lifecycle: outbox, Caller: caller, RetentionPolicyVersion: 1, Coordinator: kernel.CoordinatorConfig{MaximumDuration: 2 * time.Second, LeaseDuration: time.Minute, CurrentFingerprintKeyVersion: 1, RetainedFingerprintKeys: map[uint32][32]byte{1: {1}}, QueryPolicy: query, AdmissionPolicy: query}}
	executor, err := NewRiskPolicyChangeExecutor(config)
	if err != nil {
		t.Fatal(err)
	}
	return pool, executor, config, trace
}

type riskPolicyOutboxFailure struct {
	kernel.CanonicalRiskPolicyLifecycleContributor
	called *bool
}

func (o riskPolicyOutboxFailure) PersistLifecycle(ctx context.Context, w kernel.Work) error {
	if err := o.CanonicalRiskPolicyLifecycleContributor.PersistLifecycle(ctx, w); err != nil {
		return err
	}
	*o.called = true
	return identity.UnavailableError{}
}
func (o riskPolicyOutboxFailure) RecoverParticipant(ctx context.Context, w kernel.RecoveryWork) (kernel.RecoveryStatus, error) {
	return o.CanonicalRiskPolicyLifecycleContributor.(kernel.RecoveryContributor).RecoverParticipant(ctx, w)
}

func riskPolicyCounterStore(t *testing.T, pool *database.Pool, cfg RiskPolicyChangeConfig, policy risk.Policy) DurableCounterStore {
	t.Helper()
	key, err := risk.NewCounterDigestKey(7, bytes.Repeat([]byte{0x31}, 32))
	if err != nil {
		t.Fatal(err)
	}
	store, err := NewDurableCounterStore(DurableCounterConfig{Pool: pool, Schema: cfg.Schema, Namespace: "risk-policy-native", Policy: policy, Keys: []risk.CounterDigestKey{key}, ReplayKey: bytes.Repeat([]byte{0x54}, 32), Tenants: []string{string(cfg.TenantID)}, MaximumRecords: 1000, Timeout: 2 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	return store
}

func riskPolicyIssuerFixture(t *testing.T, pool *database.Pool, c RiskPolicyChangeExecutorConfig, selected RiskPolicySelection, store DurableCounterStore, reads *int) (risk.PhoneEvidenceIssuer, *Executor) {
	t.Helper()
	cfg := c.Authority.config
	repo, err := NewRepository(Config{Schema: cfg.Schema, PolicyVersion: selected.Binding().Version(), EvidenceKeys: cfg.EvidenceKeys, EnvelopeKeys: map[string][]byte{"wrapping_v1": wrappingKey(1)}, CurrentEnvelopeKey: "wrapping_v1", ManagedPolicy: &selected})
	if err != nil {
		t.Fatal(err)
	}
	caller := c.Caller.Clone()
	caller.Request.Action, caller.Request.Resource.Type, caller.Request.Resource.ID = authorization.Action(IssueOperation().OperationID), "identity.user", "CgoKCgoKCgoKCgoKCgoKCg"
	query := &kernel.CommandQueryPolicy{Clock: clock.System{}, PolicyVersion: cfg.PolicyVersion, Authorization: siteFixturePolicy{caller: caller}}
	cc := c.Coordinator
	cc.QueryPolicy, cc.AdmissionPolicy = query, query
	executor, err := NewExecutor(ExecutorConfig{Pool: pool, Repository: repo, Audit: c.Audit, Lifecycle: c.Lifecycle, Coordinator: cc, Caller: caller, PolicyID: cfg.PolicyID, RetentionPolicyVersion: 1})
	if err != nil {
		t.Fatal(err)
	}
	counters, err := risk.NewCounterCoordinator(risk.CounterCoordinatorConfig{Policy: selected.policy, Keys: store.state.config.Keys, Store: store, Clock: time.Now, Timeout: 2 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	evaluation, err := risk.NewEvaluator(risk.EvaluatorConfig{Policy: selected.policy, Counters: &counters, Clock: time.Now, Timeout: 5 * time.Second, Sources: []risk.Source{{Name: "status", Version: "v1", Timeout: time.Second, Read: func(_ context.Context, scope risk.Context) (risk.Signal, error) {
		*reads++
		return risk.Signal{Tenant: scope.Tenant, Operation: scope.Operation, Attempt: scope.Attempt, Name: "status", State: risk.SignalClean, Trust: risk.ServerVerified, ObservedAt: scope.Now, ExpiresAt: scope.Now.Add(30 * time.Second)}, nil
	}}}})
	if err != nil {
		t.Fatal(err)
	}
	carrierConfig := risk.CarrierEvaluatorConfig{Enabled: true, PolicyVersion: selected.Binding().Version(), Lifetime: 2 * time.Minute, Clock: time.Now, Timeout: time.Second}
	original := time.Now().UTC().Truncate(time.Microsecond).Add(-time.Millisecond)
	for _, kind := range []risk.CarrierKind{risk.SIMSwap, risk.NumberRecycling, risk.Carrier} {
		carrierConfig.Sources = append(carrierConfig.Sources, risk.CarrierSource{Kind: kind, Version: "v1", Timeout: time.Second, Read: func(_ context.Context, r risk.CarrierRequest) (risk.CarrierObservation, error) {
			return risk.CarrierObservation{Binding: r.Binding, Phase: r.Phase, Kind: kind, State: risk.CarrierNegative, ProviderVersion: "v1", ObservedAt: original, ExpiresAt: original.Add(2 * time.Minute)}, nil
		}})
	}
	carrier, err := risk.NewCarrierEvaluator(carrierConfig)
	if err != nil {
		t.Fatal(err)
	}
	issuer, err := executor.NewPolicyIssuer(risk.PhoneEvidenceIssuerConfig{Evaluation: evaluation, Carrier: carrier, Clock: time.Now, Timeout: 10 * time.Second, Keys: cfg.EvidenceKeys})
	if err != nil {
		t.Fatal("actual selected issuer composition", err)
	}
	return issuer, executor
}

func riskPolicyRequest(t *testing.T, c RiskPolicyChangeExecutorConfig, version uint64) risk.PhoneEvidenceRequest {
	t.Helper()
	id, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	return risk.PhoneEvidenceRequest{CommandID: string(id), Actor: string(c.Caller.Request.Subject.ID), Recovery: risk.CarrierRequest{Phase: risk.PhoneResetInitiation, Binding: risk.PhoneRecoveryScope{Tenant: string(c.Authority.config.TenantID), Subject: "CgoKCgoKCgoKCgoKCgoKCg", RecoveryOperation: "identity.phone.password-reset-request", CanonicalNumber: "+12025550123", PreAuthTransaction: "synthetic-policy-preauth", Attempt: string(id), PolicyVersion: version}}, Subject: risk.Subject{Network: "2001:db8::1", Device: "synthetic-policy-device", IdentifierDigest: strings.Repeat("a", 64)}}
}

func riskPolicyRecord(t *testing.T, ctx context.Context, pool *database.Pool, request risk.PhoneEvidenceRequest, result risk.PhoneEvidenceResult) risk.EvidenceRecord {
	t.Helper()
	var record risk.EvidenceRecord
	var intent, proof, evidence []byte
	var version int64
	raw, _ := base64.RawURLEncoding.DecodeString(request.CommandID)
	if err := pool.Raw().QueryRow(ctx, `SELECT key_version,intent_digest,proof_digest,evidence_digest,issued_at,expires_at FROM risk_store.issued_evidence WHERE command_id=$1`, raw).Scan(&version, &intent, &proof, &evidence, &record.IssuedAt, &record.ExpiresAt); err != nil {
		t.Fatal(err)
	}
	record.KeyVersion = uint32(version)
	copy(record.IntentDigest[:], intent)
	copy(record.ProofDigest[:], proof)
	copy(record.EvidenceDigest[:], evidence)
	record.Reference = result.Evidence.Reference
	record.IssuedAt, record.ExpiresAt = record.IssuedAt.UTC(), record.ExpiresAt.UTC()
	return record
}

// Only the phone domain effect is a test seam. Native risk, original issuance,
// durable counters, reservation/check/finalize and Coordinator SQL are real.
// This does not claim the phone/password/OTP workflow is integrated.
func riskPolicyConsumer(t *testing.T, ctx context.Context, pool *database.Pool, c RiskPolicyChangeExecutorConfig, selection RiskPolicySelection, issuer risk.PhoneEvidenceIssuer, store DurableCounterStore, original risk.PhoneEvidenceRequest, record risk.EvidenceRecord) (*kernel.Coordinator, identity.Command, kernel.CommandPlan) {
	t.Helper()
	cfg := c.Authority.config
	native, err := NewRepository(Config{Schema: cfg.Schema, PolicyVersion: selection.Binding().Version(), EvidenceKeys: cfg.EvidenceKeys, EnvelopeKeys: map[string][]byte{"wrapping_v1": wrappingKey(1)}, CurrentEnvelopeKey: "wrapping_v1", ManagedPolicy: &selection, UseIssuer: &issuer, UseCounters: &store})
	if err != nil {
		t.Fatal(err)
	}
	id, _ := identity.NewCommandID()
	use, err := issuer.PrecheckUse(ctx, original, risk.EvidenceUseRequest{CommandID: string(id), Actor: original.Actor, Recovery: original.Recovery, Reference: record.Reference}, record)
	if err != nil {
		t.Fatal(err)
	}
	op := nativeUseOperation()
	binding := identity.CommandBinding{CommandID: id, TenantID: cfg.TenantID, UserID: identity.UserID(original.Recovery.Binding.Subject), ActorID: identity.ActorID(original.Actor), ActorKind: authorization.SubjectServiceAccount, OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: 1, PolicyID: "phone-policy", PolicyVersion: 1, RecordID: "phone-record", CorrelationID: string(id)}
	command, riskPlan, err := native.PrepareEvidenceUse(identity.FeatureCommandSpec{Binding: binding, Operation: op}, original, use)
	if err != nil {
		t.Fatal(err)
	}
	domain, err := kernel.NewRepository(pool, kernel.Config{MaximumDuration: 2 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	phone := &nativeRiskUsePhone{}
	registry, err := kernel.NewContributorRegistry([]kernel.Contributor{domain, &issuanceAudit{}, &issuanceOutbox{}, phone, native})
	if err != nil {
		t.Fatal(err)
	}
	coordinator, err := kernel.NewCoordinator(pool, registry, kernel.CoordinatorConfig{MaximumDuration: 3 * time.Second, LeaseDuration: time.Minute, CurrentFingerprintKeyVersion: 1, RetainedFingerprintKeys: map[uint32][32]byte{1: {1}}, QueryPolicy: &kernel.CommandQueryPolicy{Clock: clock.System{}, PolicyVersion: 1, Authorization: issuanceQueryPolicy{}}})
	if err != nil {
		t.Fatal(err)
	}
	builder, _ := audit.NewBuilder(audit.BuilderConfig{})
	seed, err := builder.Build(audit.RecordInput{OccurredAt: time.Unix(0, 0).UTC(), Action: "phone.reset", Outcome: audit.OutcomeSucceeded, Actor: audit.ActorInput{Kind: audit.ActorService, ID: string(binding.ActorID)}, Subject: audit.SubjectInput{Type: "phone", ID: binding.RecordID}, Context: audit.ContextInput{TenantID: string(cfg.TenantID), CorrelationID: binding.CorrelationID}, Policy: audit.PolicyMetadata{PolicyID: binding.PolicyID, Version: "1"}, Changes: audit.ChangeSetInput{Redacted: true}, Attributes: map[string]string{"command.id": string(id), "aggregate.type": "phone", "aggregate.id": binding.RecordID, "aggregate.before_version": "0", "aggregate.after_version": "1", "retention.class": "protected"}})
	if err != nil {
		t.Fatal(err)
	}
	digest, err := kernel.FeatureAuditBindingDigest(binding, op, "phone", seed)
	if err != nil {
		t.Fatal(err)
	}
	registration := kernel.FeatureRegistration{Contributor: phone.Descriptor(), Operation: op}
	plan, err := coordinator.PrepareCommandPlan(binding, command, kernel.CommandPlan{Contributors: registry.Descriptors(), SubjectType: "phone", Feature: &registration, RiskEvidence: &riskPlan, Lifecycle: &kernel.LifecyclePlan{EventType: "phone.reset.v1", AfterVersion: 1}, Audits: []kernel.AuditPlan{{EventType: "phone.reset", SchemaVersion: 1, Required: true, RequiredRecordCount: 1, MaxRecordBytes: 16384, MaxAggregateBytes: 16384, RetentionPolicyVersion: 1, RetentionClass: "protected", BindingDigest: digest}}})
	if err != nil {
		t.Fatal(err)
	}
	return coordinator, command, plan
}

func TestRiskPolicyNativeSelectionPostgres(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	pool, change, config, trace := riskPolicyProductionFixture(t, ctx)
	cfg := config.Authority.config
	riskPolicyQueryVolume(t, ctx, pool, cfg)
	initial, err := change.CurrentPolicy(ctx)
	if err != nil || !initial.Valid() || initial.Binding() != cfg.Current.Binding() || initial.Generation() != 1 || initial.Revision() != 1 {
		t.Fatal("initial actual owner projection", err)
	}
	staleID, _ := identity.NewCommandID()
	staleEpoch, err := change.Prepare(ctx, staleID, 1)
	if err != nil {
		t.Fatal(err)
	}
	tx, err := pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := authority.AdvanceAuthority(ctx, tx, change.actorScope(), 1, time.Second); err != nil {
		_ = tx.Rollback(ctx)
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if result, err := change.Execute(ctx, staleEpoch); err == nil || result.Outcome == identity.CommitOutcomeCommitted {
		t.Fatal("old service epoch changed current policy", err)
	}
	deniedConfig := config
	deniedPolicy := &kernel.CommandQueryPolicy{Clock: clock.System{}, PolicyVersion: cfg.PolicyVersion, Authorization: siteFixturePolicy{caller: config.Caller, deny: true}}
	deniedConfig.Coordinator.QueryPolicy, deniedConfig.Coordinator.AdmissionPolicy = deniedPolicy, deniedPolicy
	denied, err := NewRiskPolicyChangeExecutor(deniedConfig)
	if err != nil {
		t.Fatal(err)
	}
	deniedID, _ := identity.NewCommandID()
	if _, err := denied.Prepare(ctx, deniedID, 1); err == nil {
		t.Fatal("denied current service policy prepared mutation")
	}
	if current, err := denied.CurrentPolicy(ctx); err == nil || current.Valid() {
		t.Fatal("denied service obtained primary projection", err)
	}
	before, _ := config.Authority.SelectPolicy(cfg.Current)
	after, _ := config.Authority.SelectPolicy(cfg.Next)
	oldStore, newStore := riskPolicyCounterStore(t, pool, cfg, cfg.Current), riskPolicyCounterStore(t, pool, cfg, cfg.Next)
	reads := 0
	oldIssuer, _ := riskPolicyIssuerFixture(t, pool, config, before, oldStore, &reads)
	newIssuer, _ := riskPolicyIssuerFixture(t, pool, config, after, newStore, &reads)
	if result, _ := newIssuer.Evaluate(ctx, riskPolicyRequest(t, config, after.Binding().Version())); result.Outcome == risk.EvidenceCommitted || reads != 0 {
		t.Fatal("unselected successor reached providers or issuance")
	}
	original := riskPolicyRequest(t, config, before.Binding().Version())
	issued, err := oldIssuer.Evaluate(ctx, original)
	if err != nil || issued.Outcome != risk.EvidenceCommitted {
		t.Fatal("actual predecessor evidence issuance", err, issued.Outcome)
	}
	record := riskPolicyRecord(t, ctx, pool, original, issued)
	otherOriginal := riskPolicyRequest(t, config, before.Binding().Version())
	otherIssued, err := oldIssuer.Evaluate(ctx, otherOriginal)
	if err != nil || otherIssued.Outcome != risk.EvidenceCommitted {
		t.Fatal(err)
	}
	otherRecord := riskPolicyRecord(t, ctx, pool, otherOriginal, otherIssued)
	oldCoordinator, oldCommand, oldPlan := riskPolicyConsumer(t, ctx, pool, config, before, oldIssuer, oldStore, original, record)
	oldSpec, _ := oldCommand.Feature()
	reserved, _, err := oldCoordinator.ReserveCommand(ctx, oldSpec.Binding, oldCommand, oldPlan)
	if err != nil {
		t.Fatal("genuine predecessor reservation", err)
	}
	otherCoordinator, otherCommand, otherPlan := riskPolicyConsumer(t, ctx, pool, config, before, oldIssuer, oldStore, otherOriginal, otherRecord)
	var windowStart, windowEnd time.Time
	if err := pool.Raw().QueryRow(ctx, `SELECT started_at,expires_at FROM risk_store.durable_counter_windows WHERE namespace=$1 AND tenant_id=$2 AND dimension='tenant'`, oldStore.state.config.Namespace, string(cfg.TenantID)).Scan(&windowStart, &windowEnd); err != nil {
		t.Fatal(err)
	}
	failedConfig := config
	outboxAttempted := false
	failedConfig.Lifecycle = riskPolicyOutboxFailure{config.Lifecycle.(kernel.CanonicalRiskPolicyLifecycleContributor), &outboxAttempted}
	failed, err := NewRiskPolicyChangeExecutor(failedConfig)
	if err != nil {
		t.Fatal(err)
	}
	failedID, _ := identity.NewCommandID()
	failedCommand, err := failed.Prepare(ctx, failedID, 1)
	if err != nil {
		t.Fatal(err)
	}
	if result, _ := failed.Execute(ctx, failedCommand); result.Outcome == identity.CommitOutcomeCommitted || !outboxAttempted {
		t.Fatal("canonical outbox failure was not exercised atomically")
	}
	state, err := config.Authority.poolState(ctx, pool)
	if err != nil || !before.matches(state) || state.revision != 1 {
		t.Fatal("failed outbox changed primary policy", err)
	}
	id, _ := identity.NewCommandID()
	command, err := change.Prepare(ctx, id, 1)
	if err != nil {
		t.Fatal(err)
	}
	result, err := change.Execute(ctx, command)
	if err != nil || result.Outcome != identity.CommitOutcomeCommitted || result.Feature == nil || result.Feature.BeforeVersion != 1 || result.Feature.AfterVersion != 2 {
		t.Fatal("actual authoritative selection did not commit", err, result.Outcome)
	}
	state, err = config.Authority.poolState(ctx, pool)
	if err != nil || !after.matches(state) || state.revision != 2 {
		t.Fatal("successor is not actual primary selection", err)
	}
	current, err := change.CurrentPolicy(ctx)
	if err != nil || current.Binding() != cfg.Next.Binding() || current.Generation() != 2 || current.Revision() != 2 || current.AuthorityVersion() != 2 || current.TenantID() != cfg.TenantID || current.RiskPolicyID() != cfg.RiskPolicyID || current.DigestKeyReference() != initial.DigestKeyReference() || current.DigestKeyGeneration() != initial.DigestKeyGeneration() {
		t.Fatal("actual selection/key metadata projection diverged", err)
	}
	if again, err := change.Execute(ctx, command); err != nil || again.Outcome != identity.CommitOutcomeCommitted || again.Feature.AfterVersion != 2 {
		t.Fatal("original change retry altered native outcome", err)
	}
	newID, _ := identity.NewCommandID()
	if _, err := change.Prepare(ctx, newID, 1); err == nil {
		t.Fatal("stale predecessor prepared another mutation")
	}
	otherSpec, _ := otherCommand.Feature()
	if _, result, err := otherCoordinator.ReserveCommand(ctx, otherSpec.Binding, otherCommand, otherPlan); err == nil || result.Outcome == identity.CommitOutcomeCommitted {
		t.Fatal("old selection reserved previously issued evidence", err)
	}
	w, err := oldCoordinator.Begin(ctx, reserved)
	if err != nil {
		t.Fatal(err)
	}
	_, applyErr := oldCoordinator.ApplyFeature(ctx, w, oldCommand)
	aborted, abortErr := oldCoordinator.Abort(w, applyErr)
	var conflict identity.ConflictError
	if applyErr == nil || aborted.Outcome != identity.CommitOutcomeNotCommitted || !errors.As(abortErr, &conflict) {
		t.Fatal("old native evidence remained usable after selection", applyErr, abortErr)
	}
	var oldEffects int
	if err := pool.Raw().QueryRow(ctx, `SELECT count(*) FROM public.risk_use_effects WHERE command_id=$1`, string(oldSpec.Binding.CommandID)).Scan(&oldEffects); err != nil || oldEffects != 0 {
		t.Fatal("old policy reached domain effect", err)
	}
	priorReads := reads
	if result, _ := oldIssuer.Evaluate(ctx, riskPolicyRequest(t, config, before.Binding().Version())); result.Outcome == risk.EvidenceCommitted || reads != priorReads {
		t.Fatal("stale native issuer reached providers or committed")
	}
	recovered, err := oldIssuer.Recover(ctx, original)
	if err != nil || recovered.Outcome != risk.EvidenceCommitted || recovered.Evidence.Reference.Reveal() != issued.Evidence.Reference.Reveal() || !recovered.Evidence.IssuedAt.Equal(issued.Evidence.IssuedAt) || !recovered.Evidence.ExpiresAt.Equal(issued.Evidence.ExpiresAt) || reads != priorReads {
		t.Fatal("historical original recovery renewed or reevaluated evidence", err)
	}
	newOriginal := riskPolicyRequest(t, config, after.Binding().Version())
	newIssued, err := newIssuer.Evaluate(ctx, newOriginal)
	if err != nil || newIssued.Outcome != risk.EvidenceCommitted {
		t.Fatal("actual successor issuance", err, newIssued.Outcome)
	}
	newRecord := riskPolicyRecord(t, ctx, pool, newOriginal, newIssued)
	newCoordinator, newCommand, newPlan := riskPolicyConsumer(t, ctx, pool, config, after, newIssuer, newStore, newOriginal, newRecord)
	newSpec, _ := newCommand.Feature()
	newReservation, _, err := newCoordinator.ReserveCommand(ctx, newSpec.Binding, newCommand, newPlan)
	if err != nil {
		t.Fatal("successor reservation", err)
	}
	newWork, err := newCoordinator.Begin(ctx, newReservation)
	if err != nil {
		t.Fatal(err)
	}
	newResult, err := newCoordinator.ApplyFeature(ctx, newWork, newCommand)
	if err != nil {
		_, _ = newCoordinator.Abort(newWork, err)
		t.Fatal("actual successor protected use", err)
	}
	newResult, err = newCoordinator.Commit(newWork, newResult)
	if err != nil || newResult.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("actual successor use not committed", err)
	}
	counter, err := risk.NewCounterCoordinator(risk.CounterCoordinatorConfig{Policy: cfg.Next, Keys: newStore.state.config.Keys, Store: newStore, Clock: time.Now, Timeout: 2 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	for count := 4; count <= 10; count++ {
		attempt, _ := identity.NewCommandID()
		counterCommand, err := counter.Prepare(risk.Context{Tenant: string(cfg.TenantID), Operation: newOriginal.Recovery.Binding.RecoveryOperation, Attempt: string(attempt)}, newOriginal.Subject, risk.BeforeCredential)
		if err != nil {
			t.Fatal(err)
		}
		counted, err := counter.Mutate(ctx, counterCommand)
		want := risk.SignalClean
		if count == 10 {
			want = risk.SignalThrottle
		}
		if err != nil || counted.Signal.State != want {
			t.Fatal("real retained counter did not enforce tighter successor", count, err)
		}
	}
	var start, end time.Time
	var value string
	if err := pool.Raw().QueryRow(ctx, `SELECT value::text,started_at,expires_at FROM risk_store.durable_counter_windows WHERE namespace=$1 AND tenant_id=$2 AND dimension='tenant'`, newStore.state.config.Namespace, string(cfg.TenantID)).Scan(&value, &start, &end); err != nil || value != "10" || !start.Equal(windowStart) || !end.Equal(windowEnd) {
		t.Fatal("policy generation reset real counter window or keys", err)
	}
	var expiry time.Time
	var oldState string
	raw, _ := base64.RawURLEncoding.DecodeString(original.CommandID)
	if err := pool.Raw().QueryRow(ctx, `SELECT state,expires_at FROM risk_store.issued_evidence WHERE command_id=$1`, raw).Scan(&oldState, &expiry); err != nil || oldState != "released" || !expiry.Equal(record.ExpiresAt) {
		t.Fatal("old evidence deadline changed", err)
	}
	foreignConfig := config
	foreign := cfg
	foreign.RiskPolicyID, _ = identity.NewSubjectID()
	foreign.Current, foreign.Generation = cfg.Next, 2
	foreign.Next, err = cfg.Next.TightenAuthenticationLimit(8)
	if err != nil {
		t.Fatal(err)
	}
	foreignConfig.Authority, err = NewRiskPolicyChangeAuthority(foreign)
	if err != nil {
		t.Fatal(err)
	}
	foreignSelection, _ := foreignConfig.Authority.SelectPolicy(foreign.Current)
	foreignIssuer, _ := riskPolicyIssuerFixture(t, pool, foreignConfig, foreignSelection, newStore, &reads)
	priorReads = reads
	if result, _ := foreignIssuer.Evaluate(ctx, riskPolicyRequest(t, foreignConfig, foreignSelection.Binding().Version())); result.Outcome == risk.EvidenceCommitted || reads != priorReads {
		t.Fatal("foreign aggregate admitted native provider work")
	}
	var changes, outbox int
	if err := pool.Raw().QueryRow(ctx, `SELECT count(*) FROM risk_store.risk_policy_changes`).Scan(&changes); err != nil || changes != 1 {
		t.Fatal("native change not exactly once", err)
	}
	commandID, _ := base64.RawURLEncoding.DecodeString(string(id))
	if err := pool.Raw().QueryRow(ctx, `SELECT count(*) FROM public.identity_outbox_bindings WHERE command_id=$1 AND canonical_event_id IS NOT NULL`, commandID).Scan(&outbox); err != nil || outbox != 1 {
		t.Fatal("actual canonical outbox missing", err)
	}
	when := time.Now().UTC()
	scope := risk.Context{Tenant: string(cfg.TenantID), Operation: "identity.password.signin", Attempt: "synthetic-policy-assessment", Now: when}
	signals := []risk.Signal{}
	for _, name := range []string{"status", "velocity"} {
		signals = append(signals, risk.Signal{Tenant: scope.Tenant, Operation: scope.Operation, Attempt: scope.Attempt, Name: name, State: risk.SignalClean, Trust: risk.ServerVerified, ObservedAt: when, ExpiresAt: when.Add(30 * time.Second)})
	}
	assessment, err := change.AssessCurrent(ctx, scope, signals)
	if err != nil || assessment.PolicyVersion != cfg.Next.Binding().Version() || !signals[0].ObservedAt.Equal(when) {
		t.Fatal("current evaluator detached from actual native selection", err)
	}
	t.Logf("native generation=%d core-policy=%d retained-window-count=%s exact-original-expiry=%t", state.generation, state.version, value, expiry.Equal(record.ExpiresAt))
	riskPolicyQueryEvidence(t, ctx, pool, config.Authority, trace, commandID)
}
