//go:build integration

package postgres

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/risk"
	valkey "github.com/faustbrian/go-identity/risk/valkey"
	identityoutbox "github.com/faustbrian/go-transactional-outbox/postgres/identity"
)

func TestPendingCommitRecoveryUsesActualPostgresAndTLSValkey(t *testing.T) {
	ctx, config, _, _ := velocityUnavailableAuditFixture(t)
	installPublicationLifecycle(t, ctx, config)
	endpoint := os.Getenv("IDENTITY_RISK_VALKEY_TEST_ENDPOINT")
	if !strings.HasPrefix(endpoint, "rediss://localhost:") {
		t.Fatal("explicit loopback TLS Valkey required")
	}
	readInput := func(name string) []byte {
		t.Helper()
		path := os.Getenv(name)
		info, err := os.Stat(path)
		if err != nil || !info.Mode().IsRegular() || info.Size() < 1 || info.Size() > 16384 {
			t.Fatal("bounded private fixture input required")
		}
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal("private fixture input unavailable")
		}
		return data
	}
	credential, err := valkey.NewCredential("default", readInput("IDENTITY_RISK_VALKEY_TEST_PASSWORD_FILE"))
	if err != nil {
		t.Fatal("invalid fixture credential")
	}
	nativeConfig := valkey.VelocityRecoveryConfig{Namespace: config.Namespace, ReplaySecret: config.JournalKey, Policy: config.Policy, Keys: config.Keys, Endpoint: endpoint, TLS: &tls.Config{ServerName: "localhost", MinVersion: tls.VersionTLS13}, TrustPEM: readInput("IDENTITY_RISK_VALKEY_TEST_CA"), Credential: credential, Timeout: 2 * time.Second, PoolSize: 1, Topology: "standalone"}
	openNative := func() valkey.VelocityRecovery {
		t.Helper()
		owner, err := valkey.NewVelocityRecovery(nativeConfig)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			bounded, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			if err := owner.Close(bounded); err != nil {
				t.Error("owned native cleanup", err)
			}
		})
		return owner
	}
	native := openNative()
	issuer, verifier, err := native.PrimaryAuthorities()
	if err != nil {
		t.Fatal(err)
	}
	journal, err := NewVelocityJournal(config)
	if err != nil {
		t.Fatal(err)
	}
	primary, err := NewVelocityRecovery(VelocityRecoveryConfig{Journal: journal, MaximumWindow: time.Hour, LeaseDuration: 20 * time.Second, JournalIssuer: issuer, NativeVerifier: verifier})
	if err != nil {
		t.Fatal(err)
	}
	commandID, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	tenant := string(commandID)
	var epoch [16]byte
	if _, err := rand.Read(epoch[:]); err != nil {
		t.Fatal(err)
	}
	lease, err := primary.Acquire(ctx, tenant, epoch)
	if err != nil {
		t.Fatal(err)
	}
	owned, err := primary.OwnedLease(ctx, lease)
	if err != nil {
		t.Fatal(err)
	}
	// Only historical coverage age is fixture-seeded. Every current authority,
	// publication and acknowledgement comes from the actual configured owners.
	if _, err := config.Pool.Raw().Exec(ctx, `UPDATE risk_store.velocity_epochs SET journal_started_at=clock_timestamp()-interval '1 hour 1 second' WHERE tenant_id=$1 AND namespace_digest=$2 AND epoch=$3`, tenant, journal.state.namespace, epoch[:]); err != nil {
		t.Fatal(err)
	}
	cut, err := primary.PrepareCoveredClosure(ctx, lease)
	if err != nil {
		t.Fatal(err)
	}
	closure, err := primary.OwnedClosure(ctx, lease, owned, cut)
	if err != nil {
		t.Fatal(err)
	}
	if err := native.Fence(ctx, owned, risk.VelocityLease{}); err != nil {
		t.Fatal("actual TLS fence", err)
	}
	publication, err := native.Publish(ctx, owned, closure)
	if err != nil {
		t.Fatal("actual TLS publication", err)
	}
	audit, err := primary.PreparePublicationAudit(ctx, lease, owned, cut, closure, publication, VelocityPublicationAuditInput{CommandID: commandID, CorrelationID: commandID, WorkerActorID: identity.SubjectID(commandID), PolicyID: tenant})
	if err != nil {
		t.Fatal(err)
	}
	writer, err := identityoutbox.NewContributor()
	if err != nil {
		t.Fatal(err)
	}
	lifecycle, err := primary.PreparePublicationLifecycle(ctx, audit, writer)
	if err != nil {
		t.Fatal(err)
	}
	if err := primary.ConfirmPublicationLifecycle(ctx, lifecycle); err != nil {
		t.Fatal(err)
	}
	confirmation, err := primary.OwnedConfirmation(ctx, lease, owned, cut, closure, publication)
	if err != nil {
		t.Fatal(err)
	}
	ack, err := native.Confirm(ctx, owned, closure, publication, confirmation)
	if err != nil {
		t.Fatal("actual TLS acknowledgement", err)
	}
	healthy, err := primary.Activate(ctx, lease, owned, cut, closure, publication, confirmation, ack)
	if err != nil {
		t.Fatal("actual native-matched activation", err)
	}
	connection, err := primary.OwnedJournal(ctx, healthy)
	if err != nil {
		t.Fatal(err)
	}
	store, err := native.OwnedCounterStore(ctx, connection)
	if err != nil {
		t.Fatal(err)
	}
	coordinator, err := risk.NewCounterCoordinator(risk.CounterCoordinatorConfig{Policy: config.Policy, Keys: config.Keys, Store: store, Clock: func() time.Time { return time.Now().UTC().Truncate(time.Microsecond) }, Timeout: 3 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	prepare := func(attempt string) risk.CounterCommand {
		t.Helper()
		c, err := coordinator.Prepare(risk.Context{Tenant: tenant, Operation: "identity.password.signin", Attempt: attempt}, risk.Subject{Network: "192.0.2.1", Device: "owned-device", IdentifierDigest: strings.Repeat("a", 64)}, risk.BeforeCredential)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	assertResult := func(c risk.CounterCommand, result risk.CounterResult, want []risk.Counter) {
		t.Helper()
		outcome, snapshot, err := result.Declaration(c)
		if err != nil || outcome != risk.CounterCommitted || !sameAdmissionSnapshots(want, snapshot) {
			t.Fatal("original complete count/time/window changed", err)
		}
	}
	readRow := func(c risk.CounterCommand) (int64, string, int) {
		t.Helper()
		digest, err := journal.state.replay.Attempt(c)
		if err != nil {
			t.Fatal(err)
		}
		var sequence int64
		var state string
		var snapshots int
		if err := config.Pool.Raw().QueryRow(ctx, `SELECT a.sequence,a.outcome,(SELECT count(*) FROM risk_store.velocity_snapshots s WHERE s.sequence=a.sequence) FROM risk_store.velocity_attempts a WHERE a.tenant_id=$1 AND a.namespace_digest=$2 AND a.attempt_digest=$3`, tenant, journal.state.namespace, digest[:]).Scan(&sequence, &state, &snapshots); err != nil {
			t.Fatal("original journal row unavailable", err)
		}
		return sequence, state, snapshots
	}
	command := prepare("native-commit-retain-rollback")
	if _, err := config.Pool.Raw().Exec(ctx, `CREATE FUNCTION risk_store.reject_pending_snapshot() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'injected terminal retention rollback'; END $$; CREATE TRIGGER reject_pending_snapshot BEFORE INSERT ON risk_store.velocity_snapshots FOR EACH ROW EXECUTE FUNCTION risk_store.reject_pending_snapshot()`); err != nil {
		t.Fatal(err)
	}
	original, err := store.Mutate(ctx, command)
	outcome, snapshot, declarationErr := original.Declaration(command)
	if err == nil || declarationErr != nil || outcome != risk.CounterCommitted || len(snapshot) != 4 {
		t.Fatal("real native commit not conserved after actual primary rollback", err)
	}
	for _, counter := range snapshot {
		if counter.Value != 1 {
			t.Fatal("first actual debit not exactly one")
		}
	}
	sequence, state, count := readRow(command)
	if state != "pending" || count != 0 {
		t.Fatal("failed result transaction was not fully rolled back")
	}
	if result, err := store.Mutate(ctx, command); err == nil || result != (risk.CounterResult{}) {
		t.Fatal("ordinary pending replay dispatched or promoted")
	}
	stillKnown, err := native.RecoverPendingCounter(ctx, connection, command)
	if err == nil {
		t.Fatal("recovery ignored actual primary retention failure")
	}
	assertResult(command, stillKnown, snapshot)
	if same, state, count := readRow(command); same != sequence || state != "pending" || count != 0 {
		t.Fatal("failed recovery altered original row")
	}
	if _, err := config.Pool.Raw().Exec(ctx, `DROP TRIGGER reject_pending_snapshot ON risk_store.velocity_snapshots; DROP FUNCTION risk_store.reject_pending_snapshot()`); err != nil {
		t.Fatal(err)
	}
	recovered, err := native.RecoverPendingCounter(ctx, connection, command)
	if err != nil {
		t.Fatal("actual complete native receipt did not recover original pending row", err)
	}
	assertResult(command, recovered, snapshot)
	if same, state, count := readRow(command); same != sequence || state != "committed" || count != 4 {
		t.Fatal("recovery allocated a replacement intent or incomplete result")
	}
	retained, err := journal.ReadResult(ctx, command)
	if err != nil {
		t.Fatal("authenticated original result readback", err)
	}
	assertResult(command, retained, snapshot)
	again, err := native.RecoverPendingCounter(ctx, connection, command)
	if err != nil {
		t.Fatal("exact native recovery replay failed", err)
	}
	assertResult(command, again, snapshot)
	replay, err := store.Mutate(ctx, command)
	if err != nil {
		t.Fatal("ordinary original replay after recovery failed", err)
	}
	assertResult(command, replay, snapshot)
	next := prepare("next-after-original-recovery")
	nextResult, err := store.Mutate(ctx, next)
	if err != nil {
		t.Fatal("next actual native mutation failed", err)
	}
	nextOutcome, nextSnapshot, err := nextResult.Declaration(next)
	if err != nil || nextOutcome != risk.CounterCommitted || len(nextSnapshot) != 4 {
		t.Fatal("next complete native post-state missing", err)
	}
	for _, counter := range nextSnapshot {
		if counter.Value != 2 {
			t.Fatal("recovery/replay resent original debit")
		}
	}
	missing := prepare("no-original-intent")
	if result, err := native.RecoverPendingCounter(ctx, connection, missing); err == nil || result != (risk.CounterResult{}) {
		t.Fatal("missing intent produced receipt or effect")
	}
	absent := prepare("original-intent-native-absent")
	if _, err := journal.RecordAttempt(ctx, absent); err != nil {
		t.Fatal(err)
	}
	if result, err := native.RecoverPendingCounter(ctx, connection, absent); err == nil || result != (risk.CounterResult{}) {
		t.Fatal("absent native history promoted pending intent")
	}
	if _, state, count := readRow(absent); state != "pending" || count != 0 {
		t.Fatal("absence declared a terminal result")
	}
	unknown := prepare("explicit-unknown-immutable")
	unknownAttempt, err := journal.RecordAttempt(ctx, unknown)
	if err != nil {
		t.Fatal(err)
	}
	if err := journal.RecordResult(ctx, unknownAttempt, risk.CounterUnknown, nil); err != nil {
		t.Fatal(err)
	}
	if result, err := native.RecoverPendingCounter(ctx, connection, unknown); err == nil || result != (risk.CounterResult{}) {
		t.Fatal("explicit immutable unknown promoted")
	}
	if _, state, count := readRow(unknown); state != "unknown" || count != 0 {
		t.Fatal("immutable unknown overwritten")
	}
	foreign := openNative()
	if result, err := foreign.RecoverPendingCounter(ctx, connection, command); err == nil || result != (risk.CounterResult{}) {
		t.Fatal("foreign native graph adopted original custody")
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := native.RecoverPendingCounter(canceled, connection, command); !errors.Is(err, context.Canceled) {
		t.Fatal("original cancellation lost", err)
	}
	if err := primary.InvalidateHealthy(ctx, healthy); err != nil {
		t.Fatal(err)
	}
	if result, err := native.RecoverPendingCounter(ctx, connection, command); err == nil || result != (risk.CounterResult{}) {
		t.Fatal("invalidated primary custody produced receipt")
	}
	var attempts, events int
	if err := config.Pool.Raw().QueryRow(ctx, `SELECT count(*) FROM risk_store.velocity_attempts WHERE tenant_id=$1 AND namespace_digest=$2`, tenant, journal.state.namespace).Scan(&attempts); err != nil || attempts != 4 {
		t.Fatal("recovery/denial created replacement intent", err)
	}
	if err := config.Pool.Raw().QueryRow(ctx, `SELECT count(*) FROM public.outbox_messages WHERE metadata->>'identity.command_id'=$1`, tenant).Scan(&events); err != nil || events != 1 {
		t.Fatal("recovery rewrote publication event", err)
	}
	retained, err = journal.ReadResult(ctx, command)
	if err != nil {
		t.Fatal(err)
	}
	assertResult(command, retained, snapshot)
}
