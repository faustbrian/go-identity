//go:build integration

package postgres

import (
	"bytes"
	"context"
	"errors"
	"net"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-identity/risk"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
)

func TestDurableCounterRecoveryPreservesOriginalAdmission(t *testing.T) {
	ctx, policy, config := durableCounterFixture(t)
	store, err := NewDurableCounterStore(config)
	if err != nil {
		t.Fatal(err)
	}
	coordinator, err := risk.NewCounterCoordinator(risk.CounterCoordinatorConfig{Policy: policy, Keys: config.Keys, Store: store, Clock: time.Now, Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	prepare := func(attempt, device string) risk.CounterCommand {
		t.Helper()
		command, err := coordinator.Prepare(risk.Context{Tenant: "tenant", Operation: "identity.password.signin", Attempt: attempt}, risk.Subject{Network: "127.0.0.1", Device: device, IdentifierDigest: strings.Repeat("a", 64)}, risk.BeforeCredential)
		if err != nil {
			t.Fatal(err)
		}
		return command
	}
	var first, denied risk.CounterCommand
	var original []risk.Counter
	for index := 1; index <= 11; index++ {
		command := prepare("attempt-"+strconv.Itoa(index), "browser")
		evaluation, err := coordinator.Mutate(ctx, command)
		if err != nil {
			t.Fatal("native admission unavailable", err)
		}
		if (index <= 10) != (evaluation.Signal.State == risk.SignalClean) || index == 11 && evaluation.Signal.State != risk.SignalThrottle {
			t.Fatal("native admission did not enforce the configured limit", index, evaluation.Signal.State)
		}
		if index == 1 {
			first = command
			result, err := store.Recover(ctx, first)
			outcome, snapshot, declarationErr := result.Declaration(first)
			if err != nil || declarationErr != nil || outcome != risk.CounterCommitted {
				t.Fatal("original committed admission was not recoverable", err, declarationErr)
			}
			original = snapshot
		}
		if index == 11 {
			denied = command
		}
	}
	// A recreated adapter must recover the first result, not today's latest
	// window or a new observation, even when admission capacity is exhausted.
	restarted := config
	restarted.MaximumRecords = 11
	restarted.Clock = func() time.Time { t.Error("recovery sampled a new clock"); return time.Time{} }
	recoveredStore, err := NewDurableCounterStore(restarted)
	if err != nil {
		t.Fatal(err)
	}
	for _, command := range []risk.CounterCommand{first, denied} {
		result, err := recoveredStore.Recover(ctx, command)
		outcome, snapshot, declarationErr := result.Declaration(command)
		if err != nil || declarationErr != nil || outcome != risk.CounterCommitted || len(snapshot) != 4 {
			t.Fatal("restart lost the original counter result", err, declarationErr)
		}
		if command == first && !velocitySnapshotsEqual(snapshot, original) {
			t.Fatal("recovery renewed original charge or timestamps")
		}
		if command == denied {
			for _, counter := range snapshot {
				if counter.Value != 11 {
					t.Fatal("denied admission was refunded or recounted")
				}
			}
		}
	}
	staleCoordinator, err := risk.NewCounterCoordinator(risk.CounterCoordinatorConfig{Policy: policy, Keys: config.Keys, Store: durableRecoveryReader{store}, Clock: func() time.Time { return time.Now().Add(6 * time.Minute) }, Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	stale, err := staleCoordinator.Prepare(risk.Context{Tenant: "tenant", Operation: "identity.password.signin", Attempt: "attempt-1"}, risk.Subject{Network: "127.0.0.1", Device: "browser", IdentifierDigest: strings.Repeat("a", 64)}, risk.BeforeCredential)
	if err != nil {
		t.Fatal(err)
	}
	if evaluation, err := staleCoordinator.Mutate(ctx, stale); err != nil || evaluation.Outcome != risk.CounterCommitted || evaluation.Signal.State != risk.SignalUnavailable {
		t.Fatal("historical recovery gained fresh admission", err)
	}
	assertDenied := func(name string, selected DurableCounterStore, command risk.CounterCommand) {
		t.Helper()
		result, err := selected.Recover(ctx, command)
		if err == nil || result != (risk.CounterResult{}) {
			t.Fatal(name+" returned a usable recovery result", err)
		}
	}
	assertDenied("missing original", store, prepare("never-submitted", "browser"))
	assertDenied("changed original", store, prepare("attempt-1", "other-browser"))
	foreign := config
	foreign.ReplayKey = bytes.Repeat([]byte{0x55}, 32)
	foreignStore, err := NewDurableCounterStore(foreign)
	if err != nil {
		t.Fatal(err)
	}
	assertDenied("changed stable custody", foreignStore, first)
	var attempts, value int
	if err := config.Pool.Raw().QueryRow(ctx, `SELECT (SELECT count(*) FROM risk_store.durable_counter_attempts),min(value)::integer FROM risk_store.durable_counter_windows`).Scan(&attempts, &value); err != nil || attempts != 11 || value != 11 {
		t.Fatal("recovery changed retained attempts or counter state", err, attempts, value)
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if result, err := store.Recover(cancelled, first); !errors.Is(err, context.Canceled) || result != (risk.CounterResult{}) {
		t.Fatal("cancelled recovery returned a result", err)
	}
	if _, err := config.Pool.Raw().Exec(ctx, `UPDATE risk_store.durable_counter_attempts SET seal=decode(repeat('00',32),'hex')`); err != nil {
		t.Fatal(err)
	}
	assertDenied("corrupt retained result", store, first)
}

type durableRecoveryReader struct{ DurableCounterStore }

func (s durableRecoveryReader) Mutate(ctx context.Context, command risk.CounterCommand) (risk.CounterResult, error) {
	return s.Recover(ctx, command)
}

func TestDurableCounterRecoveryHonorsAuthoritativeKeyHistory(t *testing.T) {
	ctx, policy, config := durableCounterFixture(t)
	store, err := NewDurableCounterStore(config)
	if err != nil {
		t.Fatal(err)
	}
	prepare := func(selected DurableCounterStore, keys []risk.CounterDigestKey, attempt string) risk.CounterCommand {
		t.Helper()
		coordinator, err := risk.NewCounterCoordinator(risk.CounterCoordinatorConfig{Policy: policy, Keys: keys, Store: selected, Clock: time.Now, Timeout: time.Second})
		if err != nil {
			t.Fatal(err)
		}
		command, err := coordinator.Prepare(risk.Context{Tenant: "tenant", Operation: "identity.password.signin", Attempt: attempt}, risk.Subject{Network: "127.0.0.1", Device: "browser", IdentifierDigest: strings.Repeat("a", 64)}, risk.BeforeCredential)
		if err != nil {
			t.Fatal(err)
		}
		return command
	}
	original := prepare(store, config.Keys, "original")
	if _, err := store.Mutate(ctx, original); err != nil {
		t.Fatal(err)
	}
	newKey, _ := risk.NewCounterDigestKey(8, bytes.Repeat([]byte{0x32}, 32))
	rotatedConfig := config
	rotatedConfig.Keys = []risk.CounterDigestKey{newKey, config.Keys[0]}
	rotated, err := NewDurableCounterStore(rotatedConfig)
	if err != nil {
		t.Fatal(err)
	}
	current := prepare(rotated, rotatedConfig.Keys, "rotated")
	if _, err := rotated.Mutate(ctx, current); err != nil {
		t.Fatal(err)
	}
	if result, err := rotated.Recover(ctx, current); err != nil || result == (risk.CounterResult{}) {
		t.Fatal("complete current history could not recover its result", err)
	}
	if result, err := store.Recover(ctx, original); err == nil || result != (risk.CounterResult{}) {
		t.Fatal("old owner ignored newly retained authoritative keys", err)
	}
	if result, err := rotated.Recover(ctx, original); err == nil || result != (risk.CounterResult{}) {
		t.Fatal("changed command configuration was inferred during recovery", err)
	}
	if _, err := config.Pool.Raw().Exec(ctx, `DELETE FROM risk_store.durable_counter_keys WHERE key_version=7`); err != nil {
		t.Fatal(err)
	}
	if result, err := rotated.Recover(ctx, current); err == nil || result != (risk.CounterResult{}) {
		t.Fatal("missing original key history was repaired during recovery", err)
	}
	var keys int
	if err := config.Pool.Raw().QueryRow(ctx, `SELECT count(*) FROM risk_store.durable_counter_keys`).Scan(&keys); err != nil || keys != 1 {
		t.Fatal("recovery inserted missing retained keys", err, keys)
	}
}

type durableCounterAckFault struct{ *commitAckFault }

func (f durableCounterAckFault) TraceQueryStart(ctx context.Context, conn *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	ctx = f.commitAckFault.TraceQueryStart(ctx, conn, data)
	if strings.Contains(data.SQL, ".durable_counter_attempts(namespace,tenant_id,attempt_digest,") {
		return context.WithValue(ctx, ackTargetKey{}, true)
	}
	return ctx
}

func TestDurableCounterRecoveryAfterLostCommitAcknowledgement(t *testing.T) {
	ctx, policy, config := durableCounterFixture(t)
	committedStore, err := NewDurableCounterStore(config)
	if err != nil {
		t.Fatal(err)
	}
	fault := &commitAckFault{}
	faultPool, err := database.Connect(ctx, database.Config{DSN: os.Getenv("IDENTITY_RISK_POSTGRES_TEST_DSN"), MaxConns: 2, Configure: func(c *database.PoolConfig) error {
		c.ConnConfig.Database = config.Pool.Raw().Config().ConnConfig.Database
		c.ConnConfig.TLSConfig, c.ConnConfig.Fallbacks = nil, nil
		c.ConnConfig.RuntimeParams["synchronous_commit"] = "on"
		c.ConnConfig.Tracer = durableCounterAckFault{fault}
		c.ConnConfig.DialFunc = func(ctx context.Context, network, address string) (net.Conn, error) {
			conn, err := (&net.Dialer{}).DialContext(ctx, network, address)
			if err != nil {
				return nil, err
			}
			return &commitAckConn{Conn: conn, fault: fault}, nil
		}
		return nil
	}})
	if err != nil {
		t.Fatal("fault pool unavailable")
	}
	t.Cleanup(func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if err := faultPool.Close(cleanup); err != nil {
			t.Error("fault pool cleanup failed")
		}
	})
	faultConfig := config
	faultConfig.Pool = faultPool
	store, err := NewDurableCounterStore(faultConfig)
	if err != nil {
		t.Fatal(err)
	}
	coordinator, err := risk.NewCounterCoordinator(risk.CounterCoordinatorConfig{Policy: policy, Keys: config.Keys, Store: store, Clock: time.Now, Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	original, err := coordinator.Prepare(risk.Context{Tenant: "tenant", Operation: "identity.password.signin", Attempt: "lost-ack"}, risk.Subject{Network: "127.0.0.1", Device: "browser", IdentifierDigest: strings.Repeat("a", 64)}, risk.BeforeCredential)
	if err != nil {
		t.Fatal(err)
	}
	if result, err := store.Mutate(ctx, original); err == nil || result != (risk.CounterResult{}) || fault.hits.Load() != 1 {
		t.Fatal("lost acknowledgement disclosed a provisional result", err)
	}
	result, err := committedStore.Recover(ctx, original)
	outcome, snapshot, declarationErr := result.Declaration(original)
	if err != nil || declarationErr != nil || outcome != risk.CounterCommitted || len(snapshot) != 4 {
		t.Fatal("primary recovery lost the original committed attempt", err, declarationErr)
	}
	for _, counter := range snapshot {
		if counter.Value != 1 {
			t.Fatal("recovery charged the ambiguous attempt again")
		}
	}
	var attempts int
	if err := config.Pool.Raw().QueryRow(ctx, `SELECT count(*) FROM risk_store.durable_counter_attempts`).Scan(&attempts); err != nil || attempts != 1 {
		t.Fatal("ambiguity duplicated retained attempts", err, attempts)
	}
}
