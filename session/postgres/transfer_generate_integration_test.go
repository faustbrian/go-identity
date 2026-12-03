//go:build integration

package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"sync"
	"testing"
	"time"

	cappg "github.com/faustbrian/go-capability/postgres/identity"
	capability "github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	database "github.com/faustbrian/go-postgres"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
)

func testNativeTransferGeneration(t *testing.T, ctx context.Context, pool *database.Pool, execution IssueExecutorConfig, service SessionServiceConfig, reader *session.SessionService, csrf session.CSRFKey, makeStrict func(*testing.T) (session.GetRequest, session.GetResult, session.CSRFToken)) {
	t.Helper()
	fixture := newM38TransferGenerationSourceFixture(t, ctx, pool, execution, reader, csrf, makeStrict)
	owners := newM38TransferGenerationCustody(t, execution, service.Validation.Audience)
	target, err := session.NewSessionTransferTarget(fixture.TargetBinding.Intent.Origin, service.Validation.Audience, session.TransferResponseOnly)
	if err != nil {
		t.Fatal(err)
	}
	cfg := TransferGeneratorConfig{Execution: execution, Source: service, SourceOrigin: "https://identity.example.test", Target: target,
		TargetPolicy: fixture.TargetBinding.Intent.PolicyID, TargetPolicyVersion: fixture.TargetBinding.Intent.PolicyVersion, SourceCSRF: csrf,
		RequestKeys: owners.RequestKeys, Counters: owners.Counters, Capabilities: owners.Issuer, Preparation: owners.Checkpoint, Envelopes: owners.Output, EnvelopeKey: owners.OutputKeyID, Deployment: "m38-test"}
	generator, err := NewTransferGenerator(pool, cfg)
	if err != nil {
		t.Fatal("compose exact native generator", err)
	}
	key, err := identity.NewIdempotencyKey([]byte("m38-native-transfer-first-command"))
	if err != nil {
		t.Fatal(err)
	}
	req := TransferGenerateRequest{Source: fixture.SourceRequest, CSRF: fixture.SourceCSRF, Origin: cfg.SourceOrigin,
		Network: netip.MustParseAddr("192.0.2.31"), TargetFlowID: fixture.TargetBinding.ID, RequestKey: key}
	bad := req
	bad.CSRF = session.CSRFToken{}
	denied, err := generator.Generate(ctx, bad)
	if err == nil || denied.Proof != (capability.Proof{}) || denied.Receipt.Outcome == identity.CommitOutcomeCommitted {
		t.Fatal("missing source synchronizer returned a proof or commit", err)
	}

	started := execution.Clock.Now()
	barrier := &transferOutputBarrier{KeyProvider: owners.OutputOwner, entered: make(chan struct{}), resume: make(chan struct{})}
	var release sync.Once
	defer release.Do(func() { close(barrier.resume) })
	withBarrier, err := envelope.NewService(barrier)
	if err != nil {
		t.Fatal(err)
	}
	firstConfig := cfg
	firstConfig.Envelopes = withBarrier
	first, err := NewTransferGenerator(pool, firstConfig)
	if err != nil {
		t.Fatal(err)
	}
	type attempt struct {
		out TransferGenerateResult
		err error
	}
	finished := make(chan attempt, 1)
	go func() {
		out, err := first.Generate(ctx, req)
		finished <- attempt{out, err}
	}()
	select {
	case <-barrier.entered:
	case early := <-finished:
		t.Fatal("original generation did not reach its acknowledged start", early.out.Receipt.Outcome, early.err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	pending, err := generator.Generate(ctx, req)
	if err != nil || pending.Receipt.Outcome != identity.CommitOutcomeInProgress || !pending.Replayed || pending.Receipt.RetryAfter <= 0 || pending.Proof != (capability.Proof{}) {
		t.Fatal("same-key overlap lost the exact in-progress transfer receipt", pending.Receipt.Outcome, err)
	}
	release.Do(func() { close(barrier.resume) })
	completed := <-finished
	issued, err := completed.out, completed.err
	if err != nil || issued.Proof == (capability.Proof{}) || issued.Replayed || issued.Receipt.Outcome != identity.CommitOutcomeCommitted ||
		issued.Receipt.Binding != pending.Receipt.Binding || !issued.ExpiresAt.After(started) || !issued.ExpiresAt.Equal(fixture.TargetBinding.ExpiresAt.Truncate(time.Second)) {
		t.Fatal("first commit did not return one bounded proof", issued.Receipt.Outcome, err)
	}
	grant, origin, _, err := owners.Issuer.ReadIssuanceOrigin(ctx, pool, issued.Proof, "identity.session.transfer-consume")
	source, _ := fixture.Source.Session.Bindings()
	expected := cappg.SessionTransferScope{TenantID: source.TenantID, UserID: source.UserID, SourceSessionID: source.SessionID,
		SourceFamilyID: source.FamilyID, SourceSessionVersion: source.Version, SourceFamilyVersion: source.FamilyVersion, TargetOrigin: target.Origin(), TargetAudience: target.Audience()}
	if err != nil || origin != issued.Receipt.Binding.CommandID || grant.Payload().MaxUses != 1 || grant.Payload().Subject != string(source.UserID) {
		t.Fatal("original signed proof was not recorded by the existing issuance owner", err)
	}
	if _, err := owners.Issuer.PrepareSessionTransferConsumption(ctx, pool, origin, expected, issued.Proof); err != nil {
		t.Fatal("published consumer verifier did not recognize the exact original scope", err)
	}
	wrong := expected
	wrong.TargetOrigin = "https://different-target.example.test"
	if _, err := owners.Issuer.PrepareSessionTransferConsumption(ctx, pool, origin, wrong, issued.Proof); err == nil {
		t.Fatal("proof authenticated a different target")
	}
	verifyTransferGenerationHistory(t, ctx, pool, generator, issued.Receipt.Binding, expected, req.TargetFlowID)
	correlated, err := generator.readTransferOrigin(ctx, source.TenantID, req.TargetFlowID, issued.Proof)
	if err != nil || correlated.command != origin || correlated.scope != expected || correlated.proof.ProofFingerprint != grant.EnvelopeDigest() {
		t.Fatal("target origin did not correlate exact committed source and proof", err)
	}

	// The native caller is recreated to ensure we read the durable original,
	// not a per-instance map or a cached successful response.
	restarted, err := NewTransferGenerator(pool, cfg)
	if err != nil {
		t.Fatal(err)
	}
	replayed, err := restarted.Generate(ctx, req)
	if err != nil || !replayed.Replayed || replayed.Receipt.Outcome != identity.CommitOutcomeCommitted || replayed.Receipt.Binding != issued.Receipt.Binding || replayed.Proof != (capability.Proof{}) {
		t.Fatal("same-key retry did not retain metadata without a proof", replayed.Receipt.Outcome, err)
	}
	changed := req
	changed.TargetFlowID, err = identity.NewPreAuthTransactionID()
	if err != nil {
		t.Fatal(err)
	}
	if got, err := restarted.readTransferOrigin(ctx, source.TenantID, changed.TargetFlowID, issued.Proof); err == nil || got != (transferOrigin{}) {
		t.Fatal("the proof's real committed origin authorized a different browser flow", err)
	}
	rejected, err := restarted.Generate(ctx, changed)
	var conflict identity.ConflictError
	if !errors.As(err, &conflict) || rejected.Proof != (capability.Proof{}) {
		t.Fatal("same-key changed flow did not conflict", err)
	}
	var proofs, charges int
	if err := pool.Raw().QueryRow(ctx, `SELECT (SELECT count(*) FROM public.capability_identity_one_use WHERE origin_command_id=$1), (SELECT count(*) FROM m38_risk.counter_charges WHERE command_id=$2)`, string(origin), mustCommandBytes(t, origin)).Scan(&proofs, &charges); err != nil || proofs != 1 || charges != 1 {
		t.Fatal("retry changed the durable proof or protected counter count", proofs, charges, err)
	}
	testRecoverInterruptedTransferGeneration(t, ctx, pool, cfg, req, owners.OutputOwner)
	t.Run("redeems only at original target", func(t *testing.T) {
		testNativeTransferRedemption(t, ctx, pool, generator, service, fixture, issued.Proof, origin, owners.OutputOwner)
	})
	t.Run("late target write failure rolls back", func(t *testing.T) {
		fresh := newM38TransferGenerationSourceFixture(t, ctx, pool, execution, reader, csrf, makeStrict)
		testTransferConsumeRollback(t, ctx, pool, generator, fresh)
	})
	t.Run("lost target commit acknowledgement recovers metadata", func(t *testing.T) {
		fresh := newM38TransferGenerationSourceFixture(t, ctx, pool, execution, reader, csrf, makeStrict)
		testTransferConsumeLostAcknowledgement(t, ctx, pool, generator, fresh)
	})
}

type transferOutputBarrier struct {
	envelope.KeyProvider
	entered, resume chan struct{}
}

func (b *transferOutputBarrier) GenerateDataKey(ctx context.Context, key string, aad envelope.Context) (envelope.DataKey, error) {
	close(b.entered)
	select {
	case <-b.resume:
		return b.KeyProvider.GenerateDataKey(ctx, key, aad)
	case <-ctx.Done():
		return envelope.DataKey{}, ctx.Err()
	}
}

type failedTransferOutput struct{ envelope.KeyProvider }

func (failedTransferOutput) GenerateDataKey(context.Context, string, envelope.Context) (envelope.DataKey, error) {
	return envelope.DataKey{}, errors.New("test: stop after acknowledged generation start")
}

func testRecoverInterruptedTransferGeneration(t *testing.T, ctx context.Context, pool *database.Pool, cfg TransferGeneratorConfig, req TransferGenerateRequest, provider envelope.KeyProvider) {
	t.Helper()
	var err error
	req.RequestKey, err = identity.NewIdempotencyKey([]byte("m38-native-transfer-interrupted"))
	if err != nil {
		t.Fatal(err)
	}
	failed := cfg
	failed.Envelopes, err = envelope.NewService(failedTransferOutput{provider})
	if err != nil {
		t.Fatal(err)
	}
	generator, err := NewTransferGenerator(pool, failed)
	if err != nil {
		t.Fatal(err)
	}
	stopped, err := generator.Generate(ctx, req)
	var unknown identity.UnknownCommitError
	if !errors.As(err, &unknown) || stopped.Receipt.Outcome != identity.CommitOutcomeUnknown || stopped.Receipt.Binding.CommandID != unknown.CommandID || stopped.Proof != (capability.Proof{}) {
		t.Fatal("interrupted preparation falsely proved rollback or disclosed a proof", stopped.Receipt.Outcome, err)
	}
	if _, err := pool.Raw().Exec(ctx, `UPDATE identity.commands SET lease_until=clock_timestamp()-interval '1 second' WHERE command_id=$1`, mustCommandBytes(t, unknown.CommandID)); err != nil {
		t.Fatal("advance only the disposable fixture's abandoned lease", err)
	}
	restarted, err := NewTransferGenerator(pool, cfg)
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		original, err := restarted.Generate(ctx, req)
		if err == nil || !original.Replayed || original.Receipt.Outcome != identity.CommitOutcomeNotCommitted || original.Receipt.Binding != stopped.Receipt.Binding || original.Proof != (capability.Proof{}) {
			t.Fatal("interrupted original outcome or terminal classification was lost on retry", original.Receipt.Outcome, err)
		}
	}
	var writes int
	if err := pool.Raw().QueryRow(ctx, `SELECT count(*) FROM public.capability_identity_one_use WHERE origin_command_id=$1`, string(unknown.CommandID)).Scan(&writes); err != nil || writes != 0 {
		t.Fatal("an unattached preparation minted a proof on retry", writes, err)
	}
}

func verifyTransferGenerationHistory(t *testing.T, ctx context.Context, pool *database.Pool, generator *TransferGenerator, binding identity.CommandBinding, expected cappg.SessionTransferScope, flow identity.PreAuthTransactionID) {
	t.Helper()
	phase := &transferGenerationPhase{owner: generator, binding: binding}
	coord, _, err := generator.coordinator(phase)
	if err != nil {
		t.Fatal(err)
	}
	wire, generation, err := coord.QueryFeaturePreparation(ctx, phase.query(), phase.caller(), kernel.SessionTransferGenerateRegistration(), phase)
	if err != nil || generation == 0 {
		t.Fatal("committed generation had no original preparation", err)
	}
	defer clear(wire)
	sealed, err := envelope.ParseEnvelope(wire)
	if err != nil {
		t.Fatal(err)
	}
	aad, err := phase.outputContext(generation)
	if err != nil {
		t.Fatal(err)
	}
	plain, err := generator.config.Envelopes.Decrypt(ctx, envelope.DecryptRequest{Envelope: sealed, Context: aad})
	if err != nil {
		t.Fatal(err)
	}
	defer clear(plain)
	var original transferGenerationOutput
	defer func() { clear(original.Checkpoint) }()
	if err := json.Unmarshal(plain, &original); err != nil || original.FlowID != flow || original.Scope != expected || len(original.Checkpoint) == 0 || original.Grant.MaxUses != 1 {
		t.Fatal("encrypted original did not retain exact pre-opened flow, source or capability", err)
	}
	var state string
	if err := pool.Raw().QueryRow(ctx, `SELECT state FROM session_store.preauth_transactions WHERE tenant_id=$1 AND flow_id=$2`, string(binding.TenantID), string(flow)).Scan(&state); err != nil || state != "issued" {
		t.Fatal("source proof generation mutated the target flow before consumption", err)
	}
}
