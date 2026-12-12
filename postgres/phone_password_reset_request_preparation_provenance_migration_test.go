package postgres

import (
	"context"
	"errors"
	"math"
	"testing"

	migrations "github.com/faustbrian/go-migrations/v3"
)

func TestPhonePasswordResetRequestPreparationProvenanceMigrationAllocation(t *testing.T) {
	for _, source := range []PhonePasswordResetRequestPreparationProvenanceMigrationSource{
		{}, {Version: 1}, {Version: 2, ValidationVersion: 2},
		{Version: migrations.Version(math.MaxInt64), ValidationVersion: migrations.Version(math.MaxUint64)},
	} {
		if history, err := source.Load(t.Context()); err == nil || history != nil {
			t.Fatal("invalid allocation returned executable migration history")
		}
	}
	source := PhonePasswordResetRequestPreparationProvenanceMigrationSource{Version: 20, ValidationVersion: 21}
	if history, err := source.Load(nil); err == nil || history != nil {
		t.Fatal("nil context returned executable history")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if history, err := source.Load(ctx); !errors.Is(err, context.Canceled) || history != nil {
		t.Fatal("cancelled context returned executable history", err)
	}
}
