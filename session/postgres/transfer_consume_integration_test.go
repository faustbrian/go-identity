//go:build integration

package postgres

import (
	"context"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
	database "github.com/faustbrian/go-postgres"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
)

func testNativeTransferRedemption(t *testing.T, ctx context.Context, pool *database.Pool, generator *TransferGenerator, config SessionServiceConfig, fixture m38TransferGenerationSourceFixture, proof capability.Proof, originCommand identity.CommandID, outputKeys envelope.KeyProvider) {
	t.Helper()
	consumer, err := NewTransferConsumer(generator, []session.DigestKey{fixture.TargetLookupKey})
	if err != nil {
		t.Fatal(err)
	}
	var drafts [4]capability.Proof
	if err := proof.Transfer(ctx, func(_ context.Context, raw []byte) error {
		for i := range drafts {
			copy, err := capability.ParseProof(string(raw), capability.DefaultLimits())
			if err != nil {
				return err
			}
			drafts[i] = copy
		}
		return nil
	}); err != nil {
		t.Fatal("could not carry the original source proof to the target", err)
	}
	key, err := identity.NewIdempotencyKey([]byte("m38-native-target-redemption"))
	if err != nil {
		t.Fatal(err)
	}
	source, err := fixture.Source.Session.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	target := generator.config.Target
	req := TransferConsumeRequest{Origin: target.Origin(), TenantID: source.TenantID, FlowID: fixture.TargetBinding.ID, Cookie: fixture.Target.Token,
		Proof: drafts[0], RequestKey: key, Network: netip.MustParseAddr("192.0.2.31")}
	bad := req
	bad.Cookie, err = session.NewToken(32)
	if err != nil {
		t.Fatal(err)
	}
	got, err := consumer.Consume(ctx, bad)
	if err == nil || got.Token != (session.Token{}) || got.Receipt.Outcome == identity.CommitOutcomeCommitted {
		t.Fatal("a different cookie redeemed the original proof", err)
	}
	// Pause the first command after it owns a live preparation. Overlap must
	// return the original command, not start an independent child generation.
	barrier := &transferOutputBarrier{KeyProvider: outputKeys, entered: make(chan struct{}), resume: make(chan struct{})}
	var release sync.Once
	resume := func() { release.Do(func() { close(barrier.resume) }) }
	paused := generator.config
	paused.Envelopes, err = envelope.NewService(barrier)
	if err != nil {
		t.Fatal(err)
	}
	pausedGenerator, err := NewTransferGenerator(pool, paused)
	if err != nil {
		t.Fatal(err)
	}
	pausedConsumer, err := NewTransferConsumer(pausedGenerator, []session.DigestKey{fixture.TargetLookupKey})
	if err != nil {
		t.Fatal(err)
	}
	type completed struct {
		result TransferConsumeResult
		err    error
	}
	done := make(chan completed, 1)
	joined := make(chan struct{})
	defer func() { resume(); <-joined }()
	started := time.Now()
	go func(r TransferConsumeRequest) {
		defer close(joined)
		out, err := pausedConsumer.Consume(ctx, r)
		done <- completed{out, err}
	}(req)
	select {
	case <-barrier.entered:
	case out := <-done:
		t.Fatal("original redemption never opened its retained preparation", out.err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	req.Proof = drafts[1]
	pending, err := consumer.Consume(ctx, req)
	if err != nil || pending.Receipt.Outcome != identity.CommitOutcomeInProgress || !pending.Replayed || pending.Recovery == (TransferConsumeRecovery{}) ||
		pending.Token != (session.Token{}) || pending.Child != (session.Session{}) {
		t.Fatal("overlapping target redemption did not return only its pending receipt", pending.Receipt.Outcome, err)
	}
	resume()
	result := <-done
	got, err = result.result, result.err
	if err != nil || got.Token == (session.Token{}) || got.Replayed || got.Receipt.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("real target custody did not return one acknowledged child", got.Receipt.Outcome, err)
	}
	if got.Receipt.Binding != pending.Receipt.Binding {
		t.Fatal("overlap was not correlated with the command that actually committed")
	}
	t.Logf("native redemption with one overlapping retry: %s in disposable PostgreSQL", time.Since(started))
	child, err := got.Child.Bindings()
	if err != nil || child.SessionID == source.SessionID || session.ValidateTransferredSession(fixture.Source.Session, got.Child, target, fixture.TargetBinding.IssuedAt) != nil {
		t.Fatal("redemption did not preserve the original bounded family", err)
	}
	credential, err := session.NewCredential(session.CredentialBearer, got.Token)
	if err != nil {
		t.Fatal(err)
	}
	reader, err := NewTransferredSessionService(pool, config, target)
	if err != nil {
		t.Fatal(err)
	}
	read := session.GetRequest{TenantID: req.TenantID, Credential: credential}
	bound, err := reader.Get(ctx, read, req.Origin)
	if err != nil || !bound.Authenticated() {
		t.Fatal("persisted child could not authenticate at its original target", err)
	}
	foreign, err := reader.Get(ctx, read, "https://different-target.example.test")
	if err != nil || foreign.Authenticated() {
		t.Fatal("persisted child authenticated at another target", err)
	}
	first := got.Receipt.Binding
	restarted, err := NewTransferConsumer(generator, []session.DigestKey{fixture.TargetLookupKey})
	if err != nil {
		t.Fatal(err)
	}
	req.Proof = drafts[2]
	retry, err := restarted.Consume(ctx, req)
	if err != nil || !retry.Replayed || retry.Receipt.Binding != first || retry.Receipt.Outcome != identity.CommitOutcomeCommitted || retry.Token != (session.Token{}) || retry.Child != (session.Session{}) {
		t.Fatal("same-key retry did not retain only the original receipt", retry.Receipt.Outcome, err)
	}
	req.RequestKey, err = identity.NewIdempotencyKey([]byte("m38-native-target-redemption-replay"))
	if err != nil {
		t.Fatal(err)
	}
	req.Proof = drafts[3]
	second, err := restarted.Consume(ctx, req)
	if err == nil || second.Token != (session.Token{}) || second.Receipt.Outcome == identity.CommitOutcomeCommitted {
		t.Fatal("another command reused the same proof or target flow", err)
	}
	var uses, links, issuances, flows int
	var state string
	if err := pool.Raw().QueryRow(ctx, `SELECT uses,state,
 (SELECT count(*) FROM session_store.session_transfer_links WHERE tenant_id=$2 AND source_session_id=$3 AND child_session_id=$4 AND target_origin=$5),
 (SELECT count(*) FROM session_store.session_issuances WHERE tenant_id=$2 AND purpose='identity.session.transfer-consume' AND family_id=$6),
 (SELECT count(*) FROM session_store.preauth_transactions WHERE tenant_id=$2 AND flow_id=$7 AND state='consumed')
 FROM public.capability_identity_one_use WHERE origin_command_id=$1`, string(originCommand), req.TenantID, source.SessionID, child.SessionID, req.Origin, source.FamilyID, string(req.FlowID)).Scan(&uses, &state, &links, &issuances, &flows); err != nil || state != "finalized" || uses != 1 || links != 1 || issuances != 1 || flows != 1 {
		t.Fatal("the target did not commit exactly one proof, flow, link and child", err, state, uses, links, issuances, flows)
	}
}
