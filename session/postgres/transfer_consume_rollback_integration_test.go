//go:build integration

package postgres

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"github.com/faustbrian/go-audit"
	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
	database "github.com/faustbrian/go-postgres"
)

func testTransferConsumeRollback(t *testing.T, ctx context.Context, pool *database.Pool, generator *TransferGenerator, fixture m38TransferGenerationSourceFixture) {
	t.Helper()
	source, err := fixture.Source.Session.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	generationKey, err := identity.NewIdempotencyKey([]byte("m38-native-transfer-rollback-generation"))
	if err != nil {
		t.Fatal(err)
	}
	network := netip.MustParseAddr("192.0.2.32")
	generated, err := generator.Generate(ctx, TransferGenerateRequest{
		Source: fixture.SourceRequest, CSRF: fixture.SourceCSRF, Origin: generator.config.SourceOrigin,
		Network: network, TargetFlowID: fixture.TargetBinding.ID, RequestKey: generationKey,
	})
	if err != nil || generated.Receipt.Outcome != identity.CommitOutcomeCommitted || generated.Replayed || generated.Proof == (capability.Proof{}) {
		t.Fatal("rollback fixture did not obtain its own acknowledged transfer proof", err)
	}
	consumer, err := NewTransferConsumer(generator, []session.DigestKey{fixture.TargetLookupKey})
	if err != nil {
		t.Fatal(err)
	}
	redemptionKey, err := identity.NewIdempotencyKey([]byte("m38-native-transfer-rollback-redemption"))
	if err != nil {
		t.Fatal(err)
	}

	// PostgreSQL sequence advancement survives transaction rollback. Advance
	// only after observing both newly inserted rows, so an earlier denial or
	// failure cannot satisfy the late-write rollback assertion.
	if _, err := pool.Raw().Exec(ctx, `CREATE SEQUENCE public.m38_transfer_rollback_reached;
CREATE FUNCTION public.reject_m38_transfer_link() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF NOT EXISTS(SELECT 1 FROM session_store.sessions WHERE tenant_id=NEW.tenant_id AND session_id=NEW.child_session_id)
 OR NOT EXISTS(SELECT 1 FROM session_store.session_transfer_links WHERE tenant_id=NEW.tenant_id AND child_session_id=NEW.child_session_id) THEN
  RAISE EXCEPTION 'synthetic transfer fixture did not observe child and link';
 END IF;
 PERFORM nextval('public.m38_transfer_rollback_reached');
 RAISE EXCEPTION 'synthetic failure after transfer child and link writes';
END $$;
CREATE TRIGGER reject_m38_transfer_link AFTER INSERT ON session_store.session_transfer_links
 FOR EACH ROW EXECUTE FUNCTION public.reject_m38_transfer_link()`); err != nil {
		t.Fatal("late transfer rollback fixture installation", err)
	}
	defer func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if _, err := pool.Raw().Exec(cleanup, `DROP TRIGGER reject_m38_transfer_link ON session_store.session_transfer_links;
DROP FUNCTION public.reject_m38_transfer_link();
DROP SEQUENCE public.m38_transfer_rollback_reached`); err != nil {
			t.Error("late transfer rollback fixture cleanup", err)
		}
	}()
	result, consumeErr := consumer.Consume(ctx, TransferConsumeRequest{
		Origin: generator.config.Target.Origin(), TenantID: source.TenantID, FlowID: fixture.TargetBinding.ID,
		Cookie: fixture.Target.Token, Proof: generated.Proof, RequestKey: redemptionKey, Network: network,
	})
	if consumeErr == nil || result.Receipt.Outcome == identity.CommitOutcomeCommitted || result.Token != (session.Token{}) || result.Child != (session.Session{}) {
		t.Fatal("failed transfer disclosed a child, credential or successful receipt", consumeErr)
	}
	var reached bool
	if err := pool.Raw().QueryRow(ctx, `SELECT is_called FROM public.m38_transfer_rollback_reached`).Scan(&reached); err != nil || !reached {
		t.Fatal("transfer did not reach the failure after child and link writes", err)
	}
	if result.Receipt.Binding.CommandID == "" {
		t.Fatal("failed transfer lost its command identity")
	}

	var uses, links, children, issuances, successAudits, lifecycle int
	var proofState, flowState string
	if err := pool.Raw().QueryRow(ctx, `SELECT uses,state,
 (SELECT state FROM session_store.preauth_transactions WHERE tenant_id=$2 AND flow_id=$3),
 (SELECT count(*) FROM session_store.session_transfer_links WHERE tenant_id=$2 AND source_session_id=$4),
 (SELECT count(*) FROM session_store.sessions WHERE tenant_id=$2 AND family_id=$5 AND session_id<>$4),
 (SELECT count(*) FROM session_store.session_issuances WHERE tenant_id=$2 AND family_id=$5 AND purpose='identity.session.transfer-consume'),
 (SELECT count(*) FROM audit.identity_command_bindings b JOIN audit.records r ON r.record_id=b.event_id WHERE b.command_id=$6 AND r.outcome=$7),
 (SELECT count(*) FROM public.identity_outbox_bindings WHERE command_id=$6)
 FROM public.capability_identity_one_use WHERE origin_command_id=$1`,
		string(generated.Receipt.Binding.CommandID), string(source.TenantID), string(fixture.TargetBinding.ID), source.SessionID,
		source.FamilyID, mustCommandBytes(t, result.Receipt.Binding.CommandID), int64(audit.OutcomeSucceeded)).Scan(
		&uses, &proofState, &flowState, &links, &children, &issuances, &successAudits, &lifecycle); err != nil {
		t.Fatal("late transfer rollback observation", err)
	}
	// Releasing the reservation may terminally release this one-use proof.
	// Rollback must not finalize a use; it need not make that proof reusable.
	if uses != 0 || proofState == "finalized" || flowState != "issued" || links != 0 || children != 0 || issuances != 0 || successAudits != 0 || lifecycle != 0 {
		t.Fatal("late transfer failure retained consumption or success effects", uses, proofState, flowState, links, children, issuances, successAudits, lifecycle)
	}
	current, err := generator.source.Get(ctx, fixture.SourceRequest)
	if err != nil || !current.Authenticated {
		t.Fatal("late transfer rollback invalidated the original source", err)
	}
	currentSource, err := current.Session.Bindings()
	if err != nil || currentSource.SessionID != source.SessionID || currentSource.Version != source.Version || currentSource.FamilyID != source.FamilyID || currentSource.FamilyVersion != source.FamilyVersion {
		t.Fatal("late transfer rollback changed original source authority", err)
	}
}
