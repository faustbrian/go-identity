package postgres

import (
	"context"
	"errors"
	"math"
	"testing"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

func TestUserAnonymizeDeliveryOriginsMigrationRejectsUnsafeInput(t *testing.T) {
	for _, source := range []UserAnonymizeDeliveryOriginsMigrationSource{
		{}, {Schema: "public", Version: 104}, {Schema: "otp_store;drop", Version: 104},
		{Schema: "otp_store"}, {Schema: "otp_store", Version: migrations.Version(math.MaxInt64) + 1},
	} {
		history, err := source.Load(context.Background())
		var invalid identity.InvalidInputError
		if !errors.As(err, &invalid) || len(history) != 0 {
			t.Fatal("unsafe native origin installation accepted", err)
		}
	}
	source := UserAnonymizeDeliveryOriginsMigrationSource{Schema: "otp_store", Version: 104}
	if history, err := source.Load(nil); err == nil || len(history) != 0 {
		t.Fatal("nil installation context accepted")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if history, err := source.Load(ctx); !errors.Is(err, context.Canceled) || len(history) != 0 {
		t.Fatal("cancelled installation accepted", err)
	}
}
