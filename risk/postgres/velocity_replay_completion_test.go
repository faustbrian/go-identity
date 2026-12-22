package postgres

import (
	"context"
	"errors"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

func TestReplayCompletionMigrationAppendsTableThenConcurrentIndex(t *testing.T) {
	base := VelocityActivationMigrationSource{Base: VelocityPublicationMigrationSource{Base: VelocityCoverageMigrationSource{Base: VelocityAppliedMigrationSource{Base: VelocityReplayMigrationSource{Base: VelocityIntegrityMigrationSource{Base: VelocityIntentMigrationSource{Base: VelocityMigrationSource{Base: CounterMigrationSource{Base: ReservationMigrationSource{Base: IssuanceIDMigrationSource{Base: MigrationSource{Schema: "risk_store", Version: 20}, Version: 21}, Version: 22}, Version: 23}, Version: 24}, Version: 25}, Version: 26}, Version: 27}, Version: 28}, Version: 29}, Version: 30}, Version: 31}
	publication := VelocityPublicationLifecycleMigrationSource{Base: base, Version: 32}
	original, err := publication.Load(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	s := VelocityReplayCompletionMigrationSource{Base: publication, Version: 35}
	h, err := s.Load(context.Background())
	if err != nil || len(h) != len(original)+2 {
		t.Fatal("replay completion history missing", err)
	}
	for i, old := range original {
		if h[i] != old {
			t.Fatal("installed migration history rewritten")
		}
	}
	table, index := h[len(original)], h[len(original)+1]
	if table.Version() != 35 || table.TransactionMode() != migrations.TransactionModeDefault || table.DownSQL() != "" ||
		!strings.Contains(table.UpSQL(), `CREATE TABLE "risk_store".velocity_replay_completions`) || !strings.Contains(table.UpSQL(), "PRIMARY KEY(tenant_id,epoch,generation)") {
		t.Fatal("completion table step is not keyed by tenant, epoch and generation")
	}
	if index.Version() != 36 || index.TransactionMode() != migrations.TransactionModeNone || index.DownSQL() != "" ||
		index.UpSQL() != `CREATE UNIQUE INDEX CONCURRENTLY velocity_epoch_tenant_lineage ON "risk_store".velocity_epochs(tenant_id,epoch);` {
		t.Fatal("lineage index is not a separate concurrent unique index", index.UpSQL())
	}
	// The publication expansion owns 32..34; the completion source starts after it.
	for _, version := range []migrations.Version{0, 32, 34, ^migrations.Version(0)} {
		if h, err := (VelocityReplayCompletionMigrationSource{Base: publication, Version: version}).Load(context.Background()); err == nil || h != nil {
			t.Fatal("invalid replay completion allocation accepted", version)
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

func TestReplayCompletionBindsThroughFeatureSnapshotPath(t *testing.T) {
	op := velocityReplayCompletionOperation()
	if err := op.Validate(); err != nil {
		t.Fatal("completion feature operation invalid", err)
	}
	if op.RecordRequirement != identity.FeatureRecordRequired || op.VersionPolicy != identity.FeatureVersionSnapshotImport || op.SubjectRequirement == identity.FeatureSubjectRecord {
		t.Fatal("completion is not a record-required snapshot import outside the record subject")
	}
	for _, generation := range []uint64{1, 7, ^uint64(0)} {
		if err := op.ValidateRecordVersions(0, generation); err != nil {
			t.Fatal("lease generation without predecessor refused", generation, err)
		}
	}
	for _, versions := range [][2]uint64{{0, 0}, {1, 2}, {6, 7}} {
		if op.ValidateRecordVersions(versions[0], versions[1]) == nil {
			t.Fatal("completion admitted a predecessor or a zero generation", versions)
		}
	}
	// The kernel transport operation ID is not a valid feature operation ID,
	// so the local descriptor cannot share it.
	aligned := op
	aligned.OperationID = "identity.risk_valkey.complete_replay"
	if aligned.Validate() == nil {
		t.Fatal("kernel transport operation ID became a valid feature operation ID; align the local descriptor")
	}
	// The ordinary sequential path rejects a zero predecessor with a jump.
	sequential := op
	sequential.VersionPolicy = identity.FeatureVersionSequential
	if sequential.ValidateRecordVersions(0, 7) == nil {
		t.Fatal("non-feature sequential path accepted Before 0 for a lease generation")
	}
}

func TestPrepareReplayCompletionRejectsInvalidCustody(t *testing.T) {
	var r VelocityRecovery
	input := VelocityReplayCompletionInput{CommandID: "AAAAAAAAAAAAAAAAAAAAAA", CorrelationID: "AAAAAAAAAAAAAAAAAAAAAA", WorkerActorID: "AAAAAAAAAAAAAAAAAAAAAA"}
	if c, err := r.PrepareReplayCompletion(context.Background(), VelocityRecoveryLease{}, input, nil); err == nil || c.EventID() != "" {
		t.Fatal("zero recovery prepared a completion")
	}
	if _, err := r.PrepareCoveredClosureCompleted(context.Background(), VelocityReplayCompletion{}); err == nil {
		t.Fatal("zero completion closed")
	}
	if _, err := (VelocityReplayCompletion{}).MarshalJSON(); err == nil {
		t.Fatal("completion serialized")
	}
}
