package valkey

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/faustbrian/go-identity/risk"
)

// The owned native crossing refuses a canceled caller and a command this
// owner's policy and keys did not prepare, before the primary checker or any
// native IO runs.
func TestOwnedCrossingRefusesBeforeAnyIO(t *testing.T) {
	for _, mode := range []string{"canceled", "foreign_command"} {
		t.Run(mode, func(t *testing.T) {
			f := newConfirmationFixture(t, 1)
			owner := VelocityRecovery{state: &f.owner}
			ack, err := owner.Confirm(t.Context(), f.lease, f.closure, f.publication, f.confirmation)
			if err != nil {
				t.Fatal(err)
			}
			eligible, err := f.journal.AcknowledgeEligibility(t.Context(), f.lease, f.closure, f.publication, f.confirmation, ack, func(context.Context) error { return nil })
			if err != nil {
				t.Fatal(err)
			}
			coordinator, err := risk.NewCounterCoordinator(risk.CounterCoordinatorConfig{Policy: f.owner.layout.policy, Keys: f.owner.layout.keys, Store: unusedStore{}, Clock: func() time.Time { return time.UnixMicro(f.db.now) }, Timeout: time.Second})
			if err != nil {
				t.Fatal(err)
			}
			command := prepareFixture(t, coordinator, "tenant", "crossing-attempt", "192.0.2.1")
			ctx := t.Context()
			want := error(risk.ErrInvalidCounterCommand)
			if mode == "canceled" {
				canceled, cancel := context.WithCancel(ctx)
				cancel()
				ctx, want = canceled, context.Canceled
			} else {
				_, _, other := commandFixture(t, 9, 8)
				command = prepareFixture(t, other, "tenant", "crossing-attempt", "192.0.2.1")
			}
			writes := f.db.writes
			f.wire.mu.Lock()
			requests := len(f.wire.requests)
			f.wire.mu.Unlock()
			result, err := f.owner.mutateCurrent(ctx, command, f.lease, f.closure, f.publication, f.confirmation, ack, eligible)
			f.wire.mu.Lock()
			sent := len(f.wire.requests) - requests
			f.wire.mu.Unlock()
			if !errors.Is(err, want) || result != (risk.CounterResult{}) || f.db.writes != writes || sent != 0 {
				t.Fatal("a refused crossing returned, wrote or reached the endpoint", mode, err, sent)
			}
		})
	}
}

// A credential username must be printable ASCII without spaces, as the AUTH
// wire field carries it bare; anything else is refused at construction.
func TestNewCredentialRefusesAnUnprintableUsername(t *testing.T) {
	for _, username := range []string{"de fault", "default\n", "dé"} {
		if _, err := NewCredential(username, []byte("password")); !errors.Is(err, risk.ErrInvalidPolicy) {
			t.Fatal("an unprintable username was accepted", err)
		}
	}
	if _, err := NewCredential("default", []byte("password")); err != nil {
		t.Fatal("a printable username was refused", err)
	}
}
