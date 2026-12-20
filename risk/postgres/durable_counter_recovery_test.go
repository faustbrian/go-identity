package postgres

import (
	"context"
	"errors"
	"testing"

	"github.com/faustbrian/go-identity/risk"
)

func TestDurableCounterRecoveryRejectsUnownedInput(t *testing.T) {
	var store DurableCounterStore
	for _, ctx := range []context.Context{nil, context.Background()} {
		result, err := store.Recover(ctx, risk.CounterCommand{})
		if !errors.Is(err, risk.ErrInvalidCounterCommand) || result != (risk.CounterResult{}) {
			t.Fatal("unowned recovery returned a result", err)
		}
	}
}
