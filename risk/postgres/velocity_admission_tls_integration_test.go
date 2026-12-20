//go:build integration

package postgres

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"os"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/risk"
	valkey "github.com/faustbrian/go-identity/risk/valkey"
	identityoutbox "github.com/faustbrian/go-transactional-outbox/postgres/identity"
)

func TestHealthyAdmissionUsesActualPostgresAndTLSValkey(t *testing.T) {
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
	nativeConfig := valkey.VelocityRecoveryConfig{
		Namespace: config.Namespace, ReplaySecret: config.JournalKey, Policy: config.Policy, Keys: config.Keys,
		Endpoint: endpoint, TLS: &tls.Config{ServerName: "localhost", MinVersion: tls.VersionTLS13},
		TrustPEM: readInput("IDENTITY_RISK_VALKEY_TEST_CA"), Credential: credential,
		Timeout: 2 * time.Second, PoolSize: 1, Topology: "standalone",
	}
	native, err := valkey.NewVelocityRecovery(nativeConfig)
	if err != nil {
		t.Fatal(err)
	}
	closeNative := func(owner valkey.VelocityRecovery) {
		t.Helper()
		t.Cleanup(func() {
			bounded, stop := context.WithTimeout(context.Background(), 3*time.Second)
			defer stop()
			if err := owner.Close(bounded); err != nil {
				t.Error("owned TLS native cleanup", err)
			}
		})
	}
	closeNative(native)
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
	// Historical coverage age alone is fixture-seeded. The public owners issue
	// every current lease, cut, publication, confirmation and activation receipt.
	if _, err := config.Pool.Raw().Exec(ctx, `UPDATE risk_store.velocity_epochs SET journal_started_at=clock_timestamp()-interval '1 hour 1 second' WHERE tenant_id=$1 AND namespace_digest=$2 AND epoch=$3`, tenant, journal.state.namespace, epoch[:]); err != nil {
		t.Fatal(err)
	}
	cut, err := primary.PrepareCoveredClosure(ctx, lease)
	if err != nil {
		t.Fatal(err)
	}
	closed, err := primary.OwnedClosure(ctx, lease, owned, cut)
	if err != nil {
		t.Fatal(err)
	}
	if err := native.Fence(ctx, owned, risk.VelocityLease{}); err != nil {
		t.Fatal("actual TLS fence", err)
	}
	publication, err := native.Publish(ctx, owned, closed)
	if err != nil {
		t.Fatal("actual TLS publication", err)
	}
	audit, err := primary.PreparePublicationAudit(ctx, lease, owned, cut, closed, publication, VelocityPublicationAuditInput{CommandID: commandID, CorrelationID: commandID, WorkerActorID: identity.SubjectID(commandID), PolicyID: string(commandID)})
	if err != nil {
		t.Fatal(err)
	}
	writer, err := identityoutbox.NewContributor()
	if err != nil {
		t.Fatal(err)
	}
	original, err := primary.PreparePublicationLifecycle(ctx, audit, writer)
	if err != nil {
		t.Fatal(err)
	}
	if err := primary.ConfirmPublicationLifecycle(ctx, original); err != nil {
		t.Fatal(err)
	}
	confirmation, err := primary.OwnedConfirmation(ctx, lease, owned, cut, closed, publication)
	if err != nil {
		t.Fatal(err)
	}
	if healthy, err := primary.Activate(ctx, lease, owned, cut, closed, publication, confirmation, risk.VelocityNativeConfirmation{}); err == nil || healthy != (VelocityHealthy{}) {
		t.Fatal("primary confirmation alone activated admission")
	}
	ack, err := native.Confirm(ctx, owned, closed, publication, confirmation)
	if err != nil {
		t.Fatal("actual TLS native confirmation", err)
	}
	preActivation, err := primary.OwnedJournal(ctx, VelocityHealthy{})
	if err == nil {
		t.Fatal("native acknowledgement without primary activation exported admission")
	}
	if store, err := native.OwnedCounterStore(ctx, preActivation); err == nil || store != nil {
		t.Fatal("pre-activation journal created a native admission store")
	}
	var canonical []byte
	if err := config.Pool.Raw().QueryRow(ctx, `SELECT payload FROM public.outbox_messages WHERE metadata->>'identity.command_id'=$1`, tenant).Scan(&canonical); err != nil {
		t.Fatal(err)
	}
	healthy, err := primary.Activate(ctx, lease, owned, cut, closed, publication, confirmation, ack)
	if err != nil {
		t.Fatal("authority-matched primary activation", err)
	}
	connection, err := primary.OwnedJournal(ctx, healthy)
	if err != nil {
		t.Fatal("actual activated journal export", err)
	}
	if err := native.CheckCurrent(ctx, connection); err != nil {
		t.Fatal("actual primary and TLS current authority", err)
	}
	store, err := native.OwnedCounterStore(ctx, connection)
	if err != nil {
		t.Fatal("actual owned admission store", err)
	}
	foreign, err := valkey.NewVelocityRecovery(nativeConfig)
	if err != nil {
		t.Fatal(err)
	}
	closeNative(foreign)
	if other, err := foreign.OwnedCounterStore(ctx, connection); err == nil || other != nil {
		t.Fatal("foreign native authority adopted original activated journal")
	}
	coordinator, err := risk.NewCounterCoordinator(risk.CounterCoordinatorConfig{Policy: config.Policy, Keys: config.Keys, Store: store, Clock: func() time.Time { return time.Now().UTC().Truncate(time.Microsecond) }, Timeout: 3 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	prepare := func(attempt string) risk.CounterCommand {
		t.Helper()
		command, err := coordinator.Prepare(risk.Context{Tenant: tenant, Operation: "identity.password.signin", Attempt: attempt}, risk.Subject{Network: "192.0.2.1", Device: "owned-device", IdentifierDigest: strings.Repeat("a", 64)}, risk.BeforeCredential)
		if err != nil {
			t.Fatal(err)
		}
		return command
	}
	readSnapshot := func(command risk.CounterCommand, value uint64) []risk.Counter {
		t.Helper()
		retained, err := journal.ReadResult(ctx, command)
		if err != nil {
			t.Fatal("real primary terminal result", err)
		}
		outcome, snapshot, err := retained.Declaration(command)
		if err != nil || outcome != risk.CounterCommitted || len(snapshot) != 4 {
			t.Fatal("actual terminal result lost full committed post-state", err)
		}
		for _, counter := range snapshot {
			if counter.Value != value {
				t.Fatal("original replay duplicated native counter debit")
			}
		}
		return snapshot
	}
	originalAttempt := prepare("original-healthy-admission")
	first, err := coordinator.Mutate(ctx, originalAttempt)
	if err != nil || first.Outcome != risk.CounterCommitted || first.Signal.State != risk.SignalClean {
		t.Fatal("activated actual two-store path did not admit its first attempt", err)
	}
	firstSnapshot := readSnapshot(originalAttempt, 1)
	replayed, err := coordinator.Mutate(ctx, originalAttempt)
	// The native result and primary replay may order their private snapshots
	// differently. Public evidence and original per-kind facts must not change.
	wantSignal, gotSignal := first.Signal, replayed.Signal
	sameTimes := wantSignal.ObservedAt.Equal(gotSignal.ObservedAt) && wantSignal.ExpiresAt.Equal(gotSignal.ExpiresAt)
	wantSignal.ObservedAt, wantSignal.ExpiresAt = gotSignal.ObservedAt, gotSignal.ExpiresAt
	if err != nil || first.Outcome != replayed.Outcome || !sameTimes || wantSignal != gotSignal || !sameAdmissionSnapshots(firstSnapshot, readSnapshot(originalAttempt, 1)) {
		t.Fatal("actual original terminal replay changed evidence or post-state", err)
	}
	nextAttempt := prepare("next-healthy-admission")
	next, err := coordinator.Mutate(ctx, nextAttempt)
	if err != nil || next.Outcome != risk.CounterCommitted || next.Signal.State != risk.SignalClean {
		t.Fatal("actual next admission failed", err)
	}
	readSnapshot(nextAttempt, 2)
	if err := primary.InvalidateHealthy(ctx, healthy); err != nil {
		t.Fatal("actual primary health invalidation", err)
	}
	if err := native.CheckCurrent(ctx, connection); err == nil {
		t.Fatal("retained journal cached invalidated primary health")
	}
	deniedAttempt := prepare("after-authoritative-invalidation")
	if result, err := store.Mutate(ctx, deniedAttempt); err == nil || result != (risk.CounterResult{}) {
		t.Fatal("stale current custody dispatched or returned an effect")
	}
	denied, err := coordinator.Mutate(ctx, deniedAttempt)
	if err != nil || denied.Outcome != risk.CounterUnknown || denied.Signal.State != risk.SignalUnavailable {
		t.Fatal("stale current authority produced positive credential evidence", err)
	}
	var attempts, events, bindings int
	var retainedCanonical []byte
	if err := config.Pool.Raw().QueryRow(ctx, `SELECT count(*) FROM risk_store.velocity_attempts WHERE tenant_id=$1 AND namespace_digest=$2`, tenant, journal.state.namespace).Scan(&attempts); err != nil || attempts != 2 {
		t.Fatal("denied/foreign/replayed admission created an extra native intent", err)
	}
	if err := config.Pool.Raw().QueryRow(ctx, `SELECT count(*) FROM public.outbox_messages WHERE metadata->>'identity.command_id'=$1`, tenant).Scan(&events); err != nil || events != 1 {
		t.Fatal("healthy admission duplicated lifecycle publication", err)
	}
	if err := config.Pool.Raw().QueryRow(ctx, `SELECT count(*) FROM public.identity_outbox_bindings WHERE canonical_event_id=$1`, string(original.EventID())).Scan(&bindings); err != nil || bindings != 1 {
		t.Fatal("healthy admission changed retained lifecycle uniqueness", err)
	}
	if err := config.Pool.Raw().QueryRow(ctx, `SELECT payload FROM public.outbox_messages WHERE metadata->>'identity.command_id'=$1`, tenant).Scan(&retainedCanonical); err != nil || !bytes.Equal(canonical, retainedCanonical) || !sameAdmissionSnapshots(firstSnapshot, readSnapshot(originalAttempt, 1)) {
		t.Fatal("activation/invalidation rewrote original canonical or committed outcome", err)
	}
}

func sameAdmissionSnapshots(want, got []risk.Counter) bool {
	if len(want) != len(got) {
		return false
	}
	for _, original := range want {
		found := false
		for _, retained := range got {
			if original.Kind == retained.Kind && original.Value == retained.Value && original.ObservedAt.Equal(retained.ObservedAt) && original.WindowStartedAt.Equal(retained.WindowStartedAt) && original.WindowExpiresAt.Equal(retained.WindowExpiresAt) {
				found = true
			}
		}
		if !found {
			return false
		}
	}
	return true
}
