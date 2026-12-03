package reference

import (
	"errors"
	"slices"
	"testing"
	"time"

	capabilitypg "github.com/faustbrian/go-capability/postgres/identity"
	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

const capabilityBoundaryOwner ModuleID = "capability/postgres/identity"

func capabilityBoundaryHistory(t *testing.T) migrationHistory {
	t.Helper()
	source, err := migrations.NewFSSource(ownedMigrationFiles{capabilitypg.Migrations()}, ".")
	if err != nil {
		t.Fatal(err)
	}
	steps, err := source.Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if len(steps) != 8 {
		t.Fatal("expected the complete pinned eight-step capability history", len(steps))
	}
	h := migrationHistory{namespace: "identity_capability", history: steps, owners: make(map[migrations.Version]ModuleID)}
	for i, step := range steps {
		if step.Version() != migrations.Version(i+1) {
			t.Fatal("capability history lost its contiguous native identities")
		}
		h.owners[step.Version()] = capabilityBoundaryOwner
	}
	return h
}

func capabilityBoundaryRecord(t *testing.T, step migrations.Migration, dirty bool) migrations.Record {
	t.Helper()
	record, err := migrations.NewRecord(migrations.RecordKindMigration, step.Version(), step.Name(), step.Checksum(), time.Unix(100, 0).UTC(), time.Second, dirty)
	if err != nil {
		t.Fatal(err)
	}
	return record
}

func capabilityBoundaryRecords(t *testing.T, h migrationHistory, count int) []migrations.Record {
	t.Helper()
	records := make([]migrations.Record, 0, count)
	for _, step := range h.history[:count] {
		records = append(records, capabilityBoundaryRecord(t, step, false))
	}
	return records
}

func TestCapabilityMigrationBoundaryPlansOnlyRequiredTransactionalPrefix(t *testing.T) {
	for _, test := range []struct {
		name          string
		installed     int
		compatibility MigrationCompatibility
		pending       int
	}{
		{"fresh", 0, MigrationRequired, 7},
		{"partially installed required prefix", 3, MigrationRequired, 4},
		{"required prefix installed", 7, MigrationCompatible, 0},
		{"optional native index installed", 8, MigrationCompatible, 0},
	} {
		t.Run(test.name, func(t *testing.T) {
			h := capabilityBoundaryHistory(t)
			records := capabilityBoundaryRecords(t, h, test.installed)
			statuses := h.project(records)
			status, ok := statuses[capabilityBoundaryOwner]
			if !ok || len(statuses) != 1 || status.RequiredVersion != 7 || status.CurrentVersion != uint64(test.installed) || status.Compatibility != test.compatibility {
				t.Fatal("wrong required capability prefix or installed compatibility", status)
			}
			snapshot := migrationSnapshot{history: h, records: records, statuses: statuses}
			plan, err := buildMigrationPlan([]migrationSnapshot{snapshot}, []ModuleID{capabilityBoundaryOwner})
			if err != nil || len(plan.Steps) != test.pending || plan.Digest == ([32]byte{}) {
				t.Fatal("required capability prefix did not produce its bounded plan", len(plan.Steps), err)
			}
			if !slices.Equal(plan.Modules, []ModuleVersion{{Module: string(capabilityBoundaryOwner), Version: uint64(test.installed)}}) {
				t.Fatal("plan did not retain the authoritative installed version")
			}
			for i, step := range plan.Steps {
				if step.Owner != capabilityBoundaryOwner || step.FromVersion != uint64(test.installed+i) || step.ToVersion != uint64(test.installed+i+1) {
					t.Fatal("required capability plan skipped or included an optional step")
				}
			}
			native, err := migrationCommand(ReferenceMigrationApplyRequest{CommandID: "capability_boundary_0001", Plan: plan}, []migrationSnapshot{snapshot}, [32]byte{1}, [32]byte{2})
			if err != nil || len(native.Histories) != 1 || len(native.Batches) != test.pending {
				t.Fatal("could not construct the bounded native capability command", err)
			}
			known := native.Histories[0]
			if known.Namespace != "identity_capability" || !slices.Equal(known.Source, h.history) || !slices.Equal(known.Base, records) {
				t.Fatal("native command discarded the optional history or changed its exact source/base")
			}
			if _, err := migrations.PlanUp(known.Source, known.Base); err != nil {
				t.Fatal("complete native capability source rejected its recognized baseline", err)
			}
			for i, batch := range native.Batches {
				if batch.Namespace != "identity_capability" || len(batch.Migrations) != 1 || batch.Migrations[0] != h.history[test.installed+i] || batch.Migrations[0].TransactionMode() != migrations.TransactionModeDefault || batch.Migrations[0].Version() > 7 {
					t.Fatal("native command changed transactional prefix bytes or attempted the optional concurrent index")
				}
			}
			if h.history[7].TransactionMode() != migrations.TransactionModeNone {
				t.Fatal("complete known source lost the native concurrent index mode")
			}
		})
	}
}

func TestCapabilityMigrationBoundaryDoesNotExemptOtherHistoryIdentities(t *testing.T) {
	for _, variant := range []string{"namespace", "name", "version", "transaction mode"} {
		t.Run(variant, func(t *testing.T) {
			h := capabilityBoundaryHistory(t)
			original := h.history[7]
			version, name, mode := original.Version(), original.Name(), original.TransactionMode()
			switch variant {
			case "namespace":
				h.namespace = "other_capability"
			case "name":
				name = "other_capability_index"
			case "version":
				version = 9
			case "transaction mode":
				mode = migrations.TransactionModeDefault
			}
			changed, err := migrations.NewMigration(version, name, mode, original.UpSQL(), original.DownSQL())
			if err != nil {
				t.Fatal(err)
			}
			h.history[7] = changed
			delete(h.owners, original.Version())
			h.owners[version] = capabilityBoundaryOwner
			statuses := h.project(nil)
			status := statuses[capabilityBoundaryOwner]
			if status.RequiredVersion != uint64(version) || status.Compatibility != MigrationRequired {
				t.Fatal("an unrelated migration identity was exempted from required history", status)
			}
			plan, err := buildMigrationPlan([]migrationSnapshot{{history: h, statuses: statuses}}, []ModuleID{capabilityBoundaryOwner})
			if err != nil || len(plan.Steps) != 8 || plan.Steps[7].ToVersion != uint64(version) {
				t.Fatal("an unrelated migration identity disappeared from the required plan", err)
			}
		})
	}
}

func TestCapabilityMigrationBoundaryRejectsUnresolvedOrAlteredOptionalHistory(t *testing.T) {
	for _, test := range []struct {
		name          string
		mutate        func(*testing.T, migrationHistory, []migrations.Record) []migrations.Record
		compatibility MigrationCompatibility
		nativeError   error
	}{
		{"dirty native index", func(t *testing.T, h migrationHistory, records []migrations.Record) []migrations.Record {
			records[7] = capabilityBoundaryRecord(t, h.history[7], true)
			return records
		}, MigrationDirty, migrations.ErrDirty},
		{"changed native index checksum", func(t *testing.T, h migrationHistory, records []migrations.Record) []migrations.Record {
			original := h.history[7]
			changed, err := migrations.NewMigration(original.Version(), original.Name(), original.TransactionMode(), original.UpSQL()+"\n-- changed fixture bytes\n", original.DownSQL())
			if err != nil {
				t.Fatal(err)
			}
			records[7] = capabilityBoundaryRecord(t, changed, false)
			return records
		}, MigrationIncompatible, migrations.ErrChecksumMismatch},
		{"unknown later history", func(t *testing.T, _ migrationHistory, records []migrations.Record) []migrations.Record {
			unknown, err := migrations.NewMigration(9, "unknown_capability_extension", migrations.TransactionModeDefault, "SELECT 1", "")
			if err != nil {
				t.Fatal(err)
			}
			return append(records, capabilityBoundaryRecord(t, unknown, false))
		}, MigrationIncompatible, migrations.ErrDeletedMigration},
	} {
		t.Run(test.name, func(t *testing.T) {
			h := capabilityBoundaryHistory(t)
			records := test.mutate(t, h, capabilityBoundaryRecords(t, h, 8))
			statuses := h.project(records)
			if statuses[capabilityBoundaryOwner].Compatibility != test.compatibility {
				t.Fatal("optional history was incorrectly treated as a compatible required prefix", statuses[capabilityBoundaryOwner])
			}
			if _, err := migrations.PlanUp(h.history, records); !errors.Is(err, test.nativeError) {
				t.Fatal("fixture did not exercise the intended native history rejection", err)
			}
			plan, err := buildMigrationPlan([]migrationSnapshot{{history: h, records: records, statuses: statuses}}, []ModuleID{capabilityBoundaryOwner})
			var conflict identity.ConflictError
			if !errors.As(err, &conflict) || plan.Digest != ([32]byte{}) || len(plan.Steps) != 0 {
				t.Fatal("unresolved or altered optional capability history produced executable work", err)
			}
		})
	}
}
