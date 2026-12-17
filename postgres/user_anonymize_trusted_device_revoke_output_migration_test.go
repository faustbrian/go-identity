package postgres

import (
	"context"
	"errors"
	"math"
	"testing"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

func TestUserAnonymizeTrustedDeviceRevokeOutputMigrationAllocation(t *testing.T) {
	for _, source := range []UserAnonymizeTrustedDeviceRevokeOutputMigrationSource{
		{}, {Version: 4, ValidationVersion: 4}, {Version: 4, ValidationVersion: 3},
		{Version: 4, ValidationVersion: migrations.Version(math.MaxInt64) + 1},
	} {
		history, err := source.Load(t.Context())
		invalid, ok := errors.AsType[identity.InvalidInputError](err)
		if !ok || invalid.Field != "user_anonymize_trusted_device_revoke_output_migration" || history != nil {
			t.Fatal("invalid allocation returned trusted-device revoke disposition history", err)
		}
	}
	source := UserAnonymizeTrustedDeviceRevokeOutputMigrationSource{Version: math.MaxInt64 - 1, ValidationVersion: math.MaxInt64}
	//glippy:ignore nil-context -- this test proves a nil context is rejected.
	if history, err := source.Load(nil); err == nil || history != nil {
		t.Fatal("nil context returned trusted-device revoke disposition history")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if history, err := source.Load(ctx); !errors.Is(err, context.Canceled) || history != nil {
		t.Fatal("canceled migration returned history", err)
	}
	history, err := source.Load(t.Context())
	if err != nil || len(history) != 2 || history[0].Version() != source.Version || history[1].Version() != source.ValidationVersion {
		t.Fatal("valid allocation lost separate migration steps", err)
	}
	for i, name := range []string{"identity_trusted_device_revoke_output_disposition", "identity_trusted_device_revoke_output_disposition_validate"} {
		if history[i].Name() != name || history[i].DownSQL() != "" || history[i].TransactionMode() != migrations.TransactionModeDefault {
			t.Fatal("trusted-device revoke disposition lost its forward-only transactional identity")
		}
	}
}
