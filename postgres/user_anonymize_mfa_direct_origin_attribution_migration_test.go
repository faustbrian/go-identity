package postgres

import (
	"context"
	"errors"
	"math"
	"testing"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

func TestUserAnonymizeMFADirectOriginAttributionMigrationAllocation(t *testing.T) {
	for _, source := range []UserAnonymizeMFADirectOriginAttributionMigrationSource{
		{}, {Version: 4, ValidationVersion: 4, IndexVersion: 6},
		{Version: 4, ValidationVersion: 5, IndexVersion: 5},
		{Version: 4, ValidationVersion: 5, IndexVersion: migrations.Version(math.MaxInt64) + 1},
	} {
		history, err := source.Load(t.Context())
		invalid, ok := errors.AsType[identity.InvalidInputError](err)
		if !ok || invalid.Field != "user_anonymize_mfa_direct_origin_attribution_migration" || history != nil {
			t.Fatal("invalid allocation returned executable subject attribution history", err)
		}
	}
	source := UserAnonymizeMFADirectOriginAttributionMigrationSource{
		Version: math.MaxInt64 - 2, ValidationVersion: math.MaxInt64 - 1, IndexVersion: math.MaxInt64,
	}
	//glippy:ignore nil-context -- this test proves a nil context is rejected.
	if history, err := source.Load(nil); err == nil || history != nil {
		t.Fatal("nil context returned attribution history")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if history, err := source.Load(ctx); !errors.Is(err, context.Canceled) || history != nil {
		t.Fatal("canceled allocation returned history", err)
	}
	history, err := source.Load(t.Context())
	if err != nil || len(history) != 3 {
		t.Fatal("valid allocation lost separate expand, validation or online index phases", err)
	}
	for i, want := range []struct {
		version migrations.Version
		name    string
		mode    migrations.TransactionMode
	}{
		{source.Version, "identity_mfa_direct_origin_attribution", migrations.TransactionModeDefault},
		{source.ValidationVersion, "identity_mfa_direct_origin_attribution_validate", migrations.TransactionModeDefault},
		{source.IndexVersion, "identity_mfa_direct_origin_subject_index", migrations.TransactionModeNone},
	} {
		step := history[i]
		if step.Version() != want.version || step.Name() != want.name || step.TransactionMode() != want.mode || step.DownSQL() != "" {
			t.Fatal("attribution lost its forward-only phase identity")
		}
	}
}
