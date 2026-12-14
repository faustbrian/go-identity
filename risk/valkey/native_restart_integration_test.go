//go:build integration

package valkey

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-identity/risk"
)

// This opt-in fixture restarts only a disposable standalone TLS server. Its
// runner persists the complete dataset and acknowledges restart through the
// private directory handshake, as the session/valkey restart fixture does.
// Primary custody is simulated; this is not durable/Reference recovery proof.
func TestOwnedNativeRestartRejectsOriginalReplayAndFreshDebit(t *testing.T) {
	directory := os.Getenv("IDENTITY_RISK_VALKEY_RESTART_DIR")
	if directory == "" {
		t.Skip("explicit disposable restart fixture required")
	}
	info, err := os.Stat(directory)
	if err != nil || !info.IsDir() || !filepath.IsAbs(directory) {
		t.Fatal("explicit private restart directory required")
	}
	for _, name := range []string{"ready", "restarted"} {
		if _, err := os.Lstat(filepath.Join(directory, name)); !os.IsNotExist(err) {
			t.Fatal("fresh restart handshake required")
		}
	}
	endpoint := os.Getenv("IDENTITY_RISK_VALKEY_TEST_ENDPOINT")
	if !strings.HasPrefix(endpoint, "rediss://localhost:") {
		t.Fatal("loopback TLS test endpoint required")
	}
	readInput := func(name string) []byte {
		t.Helper()
		path := os.Getenv(name)
		info, err := os.Stat(path)
		if err != nil || !info.Mode().IsRegular() || info.Size() < 1 || info.Size() > 16384 {
			t.Fatal("bounded fixture input required")
		}
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal("fixture input unavailable")
		}
		return data
	}
	credential, err := NewCredential("default", bytes.TrimSpace(readInput("IDENTITY_RISK_VALKEY_TEST_PASSWORD_FILE")))
	if err != nil {
		t.Fatal("invalid fixture credential")
	}
	var epoch [16]byte
	if _, err := rand.Read(epoch[:]); err != nil {
		t.Fatal(err)
	}
	policy, keys, _ := commandFixture(t, 9, 8)
	config := VelocityRecoveryConfig{
		Namespace: "restart-" + hex.EncodeToString(epoch[:]), ReplaySecret: bytes.Repeat([]byte{7}, 32),
		Policy: policy, Keys: keys, Endpoint: endpoint,
		TLS:      &tls.Config{ServerName: "localhost", MinVersion: tls.VersionTLS12},
		TrustPEM: readInput("IDENTITY_RISK_VALKEY_TEST_CA"), Credential: credential,
		Timeout: 2 * time.Second, PoolSize: 1, Topology: "standalone",
	}
	newOwner := func() VelocityRecovery {
		t.Helper()
		owner, err := NewVelocityRecovery(config)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			if err := owner.Close(ctx); err != nil {
				t.Error("owned fixture transport cleanup failed", err)
			}
		})
		return owner
	}
	owner := newOwner()
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	journal, _, err := owner.PrimaryAuthorities()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	primaryCheck := func(context.Context) error { return nil }
	lease, err := journal.Lease(risk.VelocityLeaseBinding{
		Tenant: "tenant", Namespace: owner.state.layout.replay.Namespace(), Epoch: epoch, Generation: 1,
		Owner: [16]byte{1}, ExpiresAt: now.Add(50 * time.Second),
	}, primaryCheck)
	if err != nil {
		t.Fatal(err)
	}
	closure, err := journal.Closure(lease, risk.VelocityClosureBinding{
		ID: [32]byte{1}, Position: 0, ReplayFrom: now.Add(-time.Hour), ReplayThrough: now,
		JournalStartedAt: now.Add(-time.Hour), MaximumWindow: time.Hour,
	}, primaryCheck)
	if err != nil {
		t.Fatal(err)
	}
	if err := owner.Fence(ctx, lease, risk.VelocityLease{}); err != nil {
		t.Fatal("initial fence failed", err)
	}
	publication, err := owner.Publish(ctx, lease, closure)
	if err != nil {
		t.Fatal("initial publication failed", err)
	}
	confirmation, err := journal.AcknowledgeConfirmation(ctx, lease, closure, publication, primaryCheck)
	if err != nil {
		t.Fatal(err)
	}
	native, err := owner.Confirm(ctx, lease, closure, publication, confirmation)
	if err != nil {
		t.Fatal("initial native confirmation failed", err)
	}
	health, err := journal.AcknowledgeEligibility(ctx, lease, closure, publication, confirmation, native, primaryCheck)
	if err != nil {
		t.Fatal(err)
	}
	// The private primary seam holds its eligibility unchanged across restart;
	// only the actual owned transport can detect the changed server continuity.
	coordinator, err := risk.NewCounterCoordinator(risk.CounterCoordinatorConfig{
		Policy: policy, Keys: keys, Clock: func() time.Time { return time.Now().UTC().Truncate(time.Microsecond) },
		Timeout: 3 * time.Second,
		Store: replyStoreFunc(func(ctx context.Context, command risk.CounterCommand) (risk.CounterResult, error) {
			return owner.state.mutateCurrent(ctx, command, lease, closure, publication, confirmation, native, health)
		}),
	})
	if err != nil {
		t.Fatal(err)
	}
	original := prepareFixture(t, coordinator, "tenant", "original", "192.0.2.1")
	fresh := prepareFixture(t, coordinator, "tenant", "fresh", "192.0.2.1")
	committed, err := coordinator.Mutate(ctx, original)
	if err != nil || committed.Outcome != risk.CounterCommitted || committed.Signal.State != risk.SignalClean {
		t.Fatal("original debit did not establish healthy admission", err)
	}
	replayed, err := coordinator.Mutate(ctx, original)
	if err != nil || !reflect.DeepEqual(committed, replayed) {
		t.Fatal("pre-restart original replay changed its effect", err)
	}
	originalPlan, err := owner.state.layout.prepare(original, epoch)
	if err != nil {
		t.Fatal(err)
	}
	freshPlan, err := owner.state.layout.prepare(fresh, epoch)
	if err != nil {
		t.Fatal(err)
	}
	physicalKeys := append(append([]string(nil), originalPlan.keys...), freshPlan.keys...)
	readState := func(transport *nativeTransport) [][]string {
		t.Helper()
		state := make([][]string, len(physicalKeys))
		for i, key := range physicalKeys {
			state[i], err = transport.executeScript(ctx, `return {redis.sha1hex(redis.call('GET',KEYS[1]) or ''),string.format('%.0f',redis.call('PEXPIRETIME',KEYS[1]))}`, []string{key}, nil)
			if err != nil || len(state[i]) != 2 {
				t.Fatal("fixture state read failed", err)
			}
		}
		return state
	}
	before := readState(owner.state.transport)
	boot := owner.state.transport.boot
	// Retire only the idle fixture connection, retaining the owner's original
	// continuity baseline. Its next debit must read the new run_id, not just EOF.
	idle := <-owner.state.transport.slots
	if idle == nil {
		t.Fatal("original transport never acquired a native connection")
	}
	defer idle.close()
	deadline, _ := ctx.Deadline()
	if err := idle.raw.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	wire, err := encodeNativeRequests([][]string{{"SAVE"}})
	if err != nil || writeNativeRequest(idle.secured, wire) != nil {
		t.Fatal("fixture persistence request failed")
	}
	frame, err := readNativeFrame(idle.reader)
	if err != nil || !bytes.Equal(frame, []byte("+OK\r\n")) {
		t.Fatal("fixture persistence was not acknowledged")
	}
	idle.close()
	owner.state.transport.slots <- nil
	if err := os.WriteFile(filepath.Join(directory, "ready"), []byte("restart persisted native counters"), 0600); err != nil {
		t.Fatal(err)
	}
	ticker := time.NewTicker(20 * time.Millisecond)
	defer ticker.Stop()
	for {
		if _, err := os.Stat(filepath.Join(directory, "restarted")); err == nil {
			break
		}
		select {
		case <-ctx.Done():
			t.Fatal("disposable restart handshake deadline")
		case <-ticker.C:
		}
	}
	// A separate unactivated owner can inspect server facts, but cannot confer
	// new eligibility on the original owner or stand in for durable authority.
	inspection := newOwner()
	after := readState(inspection.state.transport)
	if inspection.state.transport.boot == boot || !reflect.DeepEqual(before, after) {
		t.Fatal("fixture did not preserve native state across a genuine changed server boot")
	}
	for _, command := range []risk.CounterCommand{original, fresh, original, fresh} {
		got, err := coordinator.Mutate(ctx, command)
		if err != nil || got.Signal.State != risk.SignalUnavailable || got.Outcome != risk.CounterUnknown {
			t.Fatal("restarted server admitted original replay or fresh debit", err, got.Outcome, got.Signal.State)
		}
		if !owner.state.transport.continuityLost || owner.state.transport.boot != boot {
			t.Fatal("selected owner silently rebound its original continuity")
		}
		if !reflect.DeepEqual(after, readState(inspection.state.transport)) {
			t.Fatal("rejected debit changed payloads or extended original authority/expiry")
		}
	}
}
