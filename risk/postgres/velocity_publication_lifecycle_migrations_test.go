package postgres

import (
	"context"
	"errors"
	"testing"

	migrations "github.com/faustbrian/go-migrations/v3"
)

func TestPublicationLifecycleMigrationRetainsOriginalHistory(t *testing.T) {
	base := VelocityActivationMigrationSource{Base: VelocityPublicationMigrationSource{Base: VelocityCoverageMigrationSource{Base: VelocityAppliedMigrationSource{Base: VelocityReplayMigrationSource{Base: VelocityIntegrityMigrationSource{Base: VelocityIntentMigrationSource{Base: VelocityMigrationSource{Base: CounterMigrationSource{Base: ReservationMigrationSource{Base: IssuanceIDMigrationSource{Base: MigrationSource{Schema: "risk_store", Version: 20}, Version: 21}, Version: 22}, Version: 23}, Version: 24}, Version: 25}, Version: 26}, Version: 27}, Version: 28}, Version: 29}, Version: 30}, Version: 31}
	original, err := base.Load(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	s := VelocityPublicationLifecycleMigrationSource{Base: base, Version: 32}
	h, err := s.Load(context.Background())
	if err != nil || len(h) != len(original)+3 {
		t.Fatal("bounded schema expansion history missing", err)
	}
	for i, old := range original {
		if h[i] != old {
			t.Fatal("installed migration history rewritten")
		}
	}
	for i := 0; i < 3; i++ {
		m := h[len(original)+i]
		if m.Version() != migrations.Version(32+i) || m.DownSQL() != "" || m.TransactionMode() != migrations.TransactionModeDefault {
			t.Fatal("invalid schema/constraint/validation sequence")
		}
	}
	for _, version := range []migrations.Version{0, 31, ^migrations.Version(0)} {
		if h, err := (VelocityPublicationLifecycleMigrationSource{Base: base, Version: version}).Load(context.Background()); err == nil || h != nil {
			t.Fatal("invalid lifecycle migration allocation accepted")
		}
	}
	//glippy:ignore nil-context -- this test proves a nil context is rejected.
	if h, err := s.Load(nil); err == nil || h != nil {
		t.Fatal("nil migration context accepted")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if h, err := s.Load(ctx); !errors.Is(err, context.Canceled) || h != nil {
		t.Fatal("migration cancellation lost", err)
	}
}
