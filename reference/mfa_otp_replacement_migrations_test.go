package reference

import (
	"testing"
	"time"

	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
)

func TestOTPReplacementDisableSelectionPreservesNativeLedgerOrder(t *testing.T) {
	ctx := t.Context()
	sources := []migrations.Source{
		sessionpg.MFARecoverySessionMigrationSource{Schema: "session_store", Version: 1},
		sessionpg.MFAFactorUpdateSessionMigrationSource{Schema: "session_store", Version: 2},
		sessionpg.MFADisableSessionMigrationSource{Schema: "session_store", Version: 3},
		sessionpg.MFATOTPReplacementSessionMigrationSource{Schema: "session_store", Version: 4},
	}
	steps := make(map[migrations.Version]migrations.Migration)
	for _, source := range sources {
		history, err := source.Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, step := range history {
			steps[step.Version()] = step
		}
	}
	catalog := func(versions []migrations.Version) []migrationHistory {
		h := migrationHistory{namespace: "identity_mfa_recovery_dispositions", owners: make(map[migrations.Version]ModuleID)}
		for _, version := range versions {
			h.history = append(h.history, steps[version])
			h.owners[version] = "identity/session/postgres"
		}
		return []migrationHistory{h}
	}
	records := func(history []migrations.Migration) []migrations.Record {
		t.Helper()
		var result []migrations.Record
		for _, step := range history {
			record, err := migrations.NewRecord(migrations.RecordKindMigration, step.Version(), step.Name(), step.Checksum(), time.Date(2026, 12, 13, 0, 0, 0, 0, time.UTC), 0, false)
			if err != nil {
				t.Fatal(err)
			}
			result = append(result, record)
		}
		return result
	}
	for _, scenario := range []struct {
		name                  string
		base, installed, want []migrations.Version
		replacement           bool
	}{
		{"historical-replacement-then-disable", []migrations.Version{1, 2, 4}, []migrations.Version{1, 2, 4}, []migrations.Version{1, 2, 4}, false},
		{"disable-then-replacement", []migrations.Version{1, 2}, []migrations.Version{1, 2, 3}, []migrations.Version{1, 2, 3, 4, 5, 6}, true},
		{"historical-disable-and-replacement", []migrations.Version{1, 2, 4}, []migrations.Version{1, 2, 3, 4}, []migrations.Version{1, 2, 3, 4, 5, 6}, true},
		{"already-managed-disable", []migrations.Version{1, 2, 3}, []migrations.Version{1, 2, 3}, []migrations.Version{1, 2, 3, 4, 5, 6}, true},
		{"otp-disable-only", []migrations.Version{1, 2}, []migrations.Version{1, 2}, []migrations.Version{1, 2, 3}, false},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			selected := &mfaOTPEnrollmentState{disable: &mfapg.DisableService{}}
			if scenario.replacement {
				selected.replacement = &mfaOTPReplacementState{}
			}
			installed := records(catalog(scenario.installed)[0].history)
			got, err := appendOTPActiveSessionHistory(ctx, catalog(scenario.base), 0, "session_store", selected, installed)
			if err != nil {
				t.Fatal(err)
			}
			if len(got[0].history) != len(scenario.want) {
				t.Fatal("selection changed the retained native history length")
			}
			for i, version := range scenario.want {
				if got[0].history[i].Version() != version || got[0].owners[version] != "identity/session/postgres" {
					t.Fatal("selection inserted, omitted or reordered a native migration", version)
				}
			}
			if _, err := migrations.PlanUp(got[0].history, installed); err != nil {
				t.Fatal("selection broke the actual immutable native ledger prefix", err)
			}
		})
	}
	t.Run("replacement-then-disable", func(t *testing.T) {
		selected := &mfaOTPEnrollmentState{replacement: &mfaOTPReplacementState{}}
		first, err := appendOTPActiveSessionHistory(ctx, catalog([]migrations.Version{1, 2}), 0, "session_store", selected, nil)
		if err != nil {
			t.Fatal(err)
		}
		installed := records(first[0].history)
		selected.disable = &mfapg.DisableService{}
		next, err := appendOTPActiveSessionHistory(ctx, catalog([]migrations.Version{1, 2}), 0, "session_store", selected, installed)
		if err != nil {
			t.Fatal(err)
		}
		if len(first[0].history) != len(next[0].history) || next[0].owners[3] != "" {
			t.Fatal("late disable inserted optional v3 after installed replacement")
		}
		for i, step := range first[0].history {
			if next[0].history[i] != step {
				t.Fatal("late disable changed an installed name, SQL or checksum")
			}
		}
		plan, err := migrations.PlanUp(next[0].history, installed)
		if err != nil || len(plan.Steps()) != 0 {
			t.Fatal("late disable required DDL already supplied by v4", err)
		}
	})
}
