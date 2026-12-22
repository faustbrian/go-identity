package reference

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/faustbrian/go-identity/risk"
)

// Deliberate native boundary doubles prove only Reference routing/lifetime.
// The dedicated external consumer proves the genuine PG/TLS path separately.
func TestPendingVelocityRecoveryUsesOnlyCurrentCapturedConnection(t *testing.T) {
	for _, mode := range []string{"commit", "native_error", "late_cancel", "unactivated", "unsupported", "busy", "foreign", "closed", "zero_command", "nil_context", "canceled"} {
		t.Run(mode, func(t *testing.T) {
			policy, keys := routerPolicy(t)
			lifetime, stop := context.WithCancel(t.Context())
			defer stop()
			drained := make(chan struct{})
			close(drained)
			state := &storeState{policy: policy, keys: keys, lifetime: lifetime, cancel: stop, drained: drained, config: VelocityStoreConfiguration{RecoveryTimeout: time.Second}, tenants: map[string]*tenantRecovery{"tenant": {counter: routedCounterStore(func(context.Context, risk.CounterCommand) (risk.CounterResult, error) {
				panic("recovery dispatched mutation")
			})}}}
			command := routerCommand(t, policy, keys, "tenant")
			binding := command.Bindings()
			var snapshot []risk.Counter
			for _, target := range binding.Targets {
				snapshot = append(snapshot, risk.Counter{Kind: string(target.Dimension), Value: 1, ObservedAt: binding.PreparedAt, WindowStartedAt: binding.PreparedAt, WindowExpiresAt: binding.PreparedAt.Add(binding.Window)})
			}
			original, err := risk.NewCounterResult(command, risk.CounterCommitted, snapshot)
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			calls := 0
			health := &velocityHealth{check: func(context.Context) error { panic("Reference substituted a second health probe") }, recoverPending: func(_ context.Context, c risk.CounterCommand) (risk.CounterResult, error) {
				calls++
				if c.Bindings().Fingerprint != binding.Fingerprint {
					t.Fatal("original command replaced")
				}
				if mode == "late_cancel" {
					cancel()
				}
				if mode == "native_error" {
					return original, risk.ErrVelocityRecoveryUnavailable
				}
				return original, nil
			}}
			velocityTestTenant(t, state).health = health
			switch mode {
			case "unactivated":
				velocityTestTenant(t, state).health = nil
			case "unsupported":
				health.recoverPending = nil
			case "busy":
				velocityTestTenant(t, state).busy = true
			case "foreign":
				command = routerCommand(t, policy, keys, "foreign")
			case "closed":
				state.closed = true
			case "zero_command":
				command = risk.CounterCommand{}
			case "nil_context":
				ctx = nil
			case "canceled":
				cancel()
			}
			result, err := (StoreSet{state: state}).RecoverPendingVelocityCounter(ctx, command)
			if mode == "commit" || mode == "native_error" || mode == "late_cancel" {
				outcome, retained, declarationErr := result.Declaration(command)
				if declarationErr != nil || outcome != risk.CounterCommitted || !reflect.DeepEqual(retained, snapshot) || calls != 1 {
					t.Fatal("original result/command crossing changed", declarationErr)
				}
				if mode == "commit" && err != nil {
					t.Fatal(err)
				}
				if mode != "commit" && err == nil {
					t.Fatal("errored recovery granted admission")
				}
			} else if err == nil || calls != 0 || result != (risk.CounterResult{}) {
				t.Fatal("unsupported/foreign/current denial crossed owner")
			}
			if (mode == "late_cancel" || mode == "canceled") && !errors.Is(err, context.Canceled) {
				t.Fatal("original context lost", err)
			}
			if mode != "unactivated" && velocityTestTenant(t, state).health != health {
				t.Fatal("recovery replaced captured authority")
			}
			if state.active != 0 {
				t.Fatal("recovery leaked active lifetime")
			}
		})
	}
}

func TestPendingVelocityRecoveryCancellationDrainsOwnedWork(t *testing.T) {
	policy, keys := routerPolicy(t)
	lifetime, cancel := context.WithCancel(t.Context())
	defer cancel()
	drained := make(chan struct{})
	close(drained)
	started := make(chan struct{})
	state := &storeState{policy: policy, keys: keys, lifetime: lifetime, cancel: cancel, drained: drained, config: VelocityStoreConfiguration{RecoveryTimeout: time.Second}, tenants: map[string]*tenantRecovery{"tenant": {
		counter: routedCounterStore(func(context.Context, risk.CounterCommand) (risk.CounterResult, error) { panic("recovery dispatched") }),
		health: &velocityHealth{recoverPending: func(ctx context.Context, _ risk.CounterCommand) (risk.CounterResult, error) {
			close(started)
			<-ctx.Done()
			return risk.CounterResult{}, ctx.Err()
		}},
	}}}
	command := routerCommand(t, policy, keys, "tenant")
	done := make(chan error, 1)
	go func() {
		_, err := (StoreSet{state: state}).RecoverPendingVelocityCounter(t.Context(), command)
		done <- err
	}()
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("original recovery did not enter owned boundary")
	}
	state.mu.Lock()
	state.closed = true
	activeDrain := state.drained
	state.cancel()
	state.mu.Unlock()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatal("StoreSet lifetime cancellation lost", err)
		}
	case <-time.After(time.Second):
		t.Fatal("owned recovery did not drain")
	}
	select {
	case <-activeDrain:
	default:
		t.Fatal("active recovery survived its completion")
	}
	if state.active != 0 || velocityTestTenant(t, state).busy {
		t.Fatal("recovery retained busy work after cancellation")
	}
}

func velocityTestTenant(t testing.TB, state *storeState) *tenantRecovery {
	t.Helper()
	tenant := state.tenants["tenant"]
	if tenant == nil {
		t.Fatal("velocity fixture lost its tenant")
	}
	return tenant
}
