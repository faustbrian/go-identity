package postgres

import (
	"context"
	"errors"
	"strings"
	"testing"

	migrations "github.com/faustbrian/go-migrations/v3"
)

func TestUnavailableLifecycleMigrationAppendsColumnThenValidation(t *testing.T) {
	base := VelocityActivationMigrationSource{Base: VelocityPublicationMigrationSource{Base: VelocityCoverageMigrationSource{Base: VelocityAppliedMigrationSource{Base: VelocityReplayMigrationSource{Base: VelocityIntegrityMigrationSource{Base: VelocityIntentMigrationSource{Base: VelocityMigrationSource{Base: CounterMigrationSource{Base: ReservationMigrationSource{Base: IssuanceIDMigrationSource{Base: MigrationSource{Schema: "risk_store", Version: 20}, Version: 21}, Version: 22}, Version: 23}, Version: 24}, Version: 25}, Version: 26}, Version: 27}, Version: 28}, Version: 29}, Version: 30}, Version: 31}
	publication := VelocityPublicationLifecycleMigrationSource{Base: base, Version: 32}
	original, err := publication.Load(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	s := VelocityUnavailableLifecycleMigrationSource{Base: publication, Version: 37}
	h, err := s.Load(context.Background())
	if err != nil || len(h) != len(original)+2 {
		t.Fatal("unavailable lifecycle history missing", err)
	}
	for i, old := range original {
		if h[i] != old {
			t.Fatal("installed migration history rewritten")
		}
	}
	column, validate := h[len(original)], h[len(original)+1]
	if column.Version() != 37 || validate.Version() != 38 || column.TransactionMode() != migrations.TransactionModeDefault || validate.TransactionMode() != migrations.TransactionModeDefault ||
		!strings.Contains(column.UpSQL(), "NOT VALID") || !strings.Contains(validate.UpSQL(), "VALIDATE CONSTRAINT velocity_epoch_unavailable_lifecycle_valid") || column.DownSQL() != "" {
		t.Fatal("unavailable lifecycle is not a NOT VALID expansion followed by validation")
	}
	for _, version := range []migrations.Version{0, 32, 34, ^migrations.Version(0)} {
		if h, err := (VelocityUnavailableLifecycleMigrationSource{Base: publication, Version: version}).Load(context.Background()); err == nil || h != nil {
			t.Fatal("invalid unavailable lifecycle allocation accepted", version)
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

func TestPrepareUnavailableLifecycleRejectsInvalidCustody(t *testing.T) {
	var r VelocityRecovery
	if l, err := r.PrepareUnavailableLifecycle(context.Background(), VelocityUnavailableAudit{}, nil); err == nil || l.EventID() != "" {
		t.Fatal("zero recovery prepared a withdrawal")
	}
	if err := r.InvalidateHealthyLifecycle(context.Background(), VelocityUnavailableLifecycle{}); err == nil {
		t.Fatal("zero withdrawal invalidated")
	}
	input := VelocityRetirementLifecycleInput{CommandID: "AAAAAAAAAAAAAAAAAAAAAA", CorrelationID: "AAAAAAAAAAAAAAAAAAAAAA", WorkerActorID: "AAAAAAAAAAAAAAAAAAAAAA"}
	if lease, err := r.AcquireRetiringLifecycle(context.Background(), "tenant", [16]byte{1}, input, nil); err == nil || lease.state != nil {
		t.Fatal("retiring acquisition accepted a missing writer or zero recovery")
	}
	if _, err := (VelocityUnavailableLifecycle{}).MarshalJSON(); err == nil {
		t.Fatal("withdrawal serialized")
	}
}
