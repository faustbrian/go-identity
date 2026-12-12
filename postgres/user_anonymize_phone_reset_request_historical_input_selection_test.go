package postgres

import (
	"strings"
	"testing"

	migrations "github.com/faustbrian/go-migrations/v3"
)

func TestHistoricalPhoneInputSelectionAppendsConcurrentIndexAfterExactCutoff(t *testing.T) {
	ctx := t.Context()
	var base historicalPhoneRetirementHistorySource
	for i, predecessor := range historicalPhoneRetirementPrerequisites() {
		step, err := migrations.NewMigration(migrations.Version(i+1), predecessor.name, migrations.TransactionModeDefault, predecessor.sql, "")
		if err != nil {
			t.Fatal(err)
		}
		base = append(base, step)
	}
	wantVersion := migrations.Version(len(base) + 1)
	selectIndex := func(history historicalPhoneRetirementHistorySource, version migrations.Version) ([]migrations.Migration, error) {
		return (UserAnonymizePhoneResetRequestHistoricalInputSelectionMigrationSource{Base: history, Version: version}).Load(ctx)
	}
	steps, err := selectIndex(base, wantVersion)
	if err != nil || len(steps) != len(base)+1 {
		t.Fatalf("selection did not append the single native forward step: %v", err)
	}
	for i, step := range base {
		if steps[i] != step {
			t.Fatal("selection changed established migration history")
		}
	}
	index := steps[len(base)]
	if index.Version() != wantVersion || index.TransactionMode() != migrations.TransactionModeNone || index.DownSQL() != "" || !strings.Contains(index.UpSQL(), "CREATE INDEX CONCURRENTLY") || !strings.Contains(index.UpSQL(), "phone_reset_request_preparation_subject_id IS NULL") {
		t.Fatal("selection did not produce the native forward-only historical range index")
	}
	if out, err := selectIndex(base[:len(base)-1], wantVersion); err == nil || out != nil {
		t.Fatal("selection accepted a history without the exact historical cutoff")
	}
	tampered := append(historicalPhoneRetirementHistorySource(nil), base...)
	prior := tampered[len(tampered)-1]
	tampered[len(tampered)-1], err = migrations.NewMigration(prior.Version(), prior.Name(), migrations.TransactionModeDefault, "SELECT 1;", "")
	if err != nil {
		t.Fatal(err)
	}
	if out, err := selectIndex(tampered, wantVersion); err == nil || out != nil {
		t.Fatal("selection accepted a different migration under the historical cutoff name")
	}
	if out, err := selectIndex(historicalPhoneRetirementHistorySource(steps), wantVersion+1); err == nil || out != nil {
		t.Fatal("selection appended a second historical range index")
	}
}
