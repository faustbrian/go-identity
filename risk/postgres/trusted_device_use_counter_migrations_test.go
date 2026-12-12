package postgres

import (
	"context"
	"errors"
	"math"
	"testing"

	migrations "github.com/faustbrian/go-migrations/v3"
)

func TestTrustedDeviceUseCounterMigrationAllocationAndCancellation(t *testing.T) {
	source := TrustedDeviceUseCounterMigrationSource{Schema: "risk_store", Version: 72}
	history, err := source.Load(context.Background())
	if err != nil || len(history) != 3 {
		t.Fatal("staged counter history unavailable", err)
	}
	for i, migration := range history {
		if migration.Version() != source.Version+migrations.Version(i) || migration.DownSQL() != "" {
			t.Fatal("permanent forward stage allocation changed")
		}
	}
	for _, invalid := range []TrustedDeviceUseCounterMigrationSource{
		{}, {Schema: "public", Version: 72}, {Schema: "identity", Version: 72},
		{Schema: "risk_store", Version: migrations.Version(math.MaxInt64) - 1},
		{Schema: "risk_store", Version: ^migrations.Version(0)},
	} {
		if history, err := invalid.Load(context.Background()); err == nil || history != nil {
			t.Fatal("invalid counter history accepted")
		}
	}
	if history, err := source.Load(nil); err == nil || history != nil {
		t.Fatal("nil migration context accepted")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if history, err := source.Load(ctx); !errors.Is(err, context.Canceled) || history != nil {
		t.Fatal("migration cancellation lost", err)
	}
}
