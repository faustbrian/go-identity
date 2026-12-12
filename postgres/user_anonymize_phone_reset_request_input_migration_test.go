package postgres

import (
	"context"
	"errors"
	"math"
	"slices"
	"testing"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

func TestUserAnonymizePhoneResetRequestInputMigrationRequiresValidVersionAndContext(t *testing.T) {
	for _, source := range []UserAnonymizePhoneResetRequestInputMigrationSource{
		{}, {Version: migrations.Version(math.MaxInt64) + 1},
	} {
		if history, err := source.Load(t.Context()); !errors.As(err, new(identity.InvalidInputError)) || history != nil {
			t.Fatal("invalid version exposed phone request input history", err)
		}
	}
	source := UserAnonymizePhoneResetRequestInputMigrationSource{Version: 31}
	if history, err := source.Load(nil); !errors.As(err, new(identity.InvalidInputError)) || history != nil {
		t.Fatal("nil context exposed phone request input history", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if history, err := source.Load(ctx); !errors.Is(err, context.Canceled) || history != nil {
		t.Fatal("cancelled source exposed phone request input history", err)
	}
}

func TestUserAnonymizePhoneResetRequestInputMigrationRetainsForwardHistory(t *testing.T) {
	source := UserAnonymizePhoneResetRequestInputMigrationSource{Version: 31}
	history, err := source.Load(t.Context())
	if err != nil || len(history) != 1 || history[0].Version() != 31 || history[0].Name() != "identity_phone_reset_request_input_disposition" || history[0].DownSQL() != "" {
		t.Fatal("phone request input history lost its forward-only identity", err)
	}
	repeated, err := source.Load(t.Context())
	if err != nil || !slices.Equal(history, repeated) {
		t.Fatal("loading phone request input disposition changed immutable history", err)
	}
	history[0] = migrations.Migration{}
	if again, err := source.Load(t.Context()); err != nil || !slices.Equal(again, repeated) {
		t.Fatal("caller can mutate phone request input disposition history", err)
	}
}
