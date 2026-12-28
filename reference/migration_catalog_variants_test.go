package reference

import (
	"testing"
	"time"

	migrations "github.com/faustbrian/go-migrations/v3"
)

func variantStep(t *testing.T, version migrations.Version, name, sql string) migrations.Migration {
	t.Helper()
	m, err := migrations.NewMigration(version, name, migrations.TransactionModeDefault, sql, "")
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func variantRecords(t *testing.T, steps ...migrations.Migration) []migrations.Record {
	t.Helper()
	records := make([]migrations.Record, 0, len(steps))
	for i, step := range steps {
		r, err := migrations.NewRecord(migrations.RecordKindMigration, step.Version(), step.Name(), step.Checksum(), time.Unix(int64(i+1), 0), time.Second, false)
		if err != nil {
			t.Fatal(err)
		}
		records = append(records, r)
	}
	return records
}

// A ledger resolves to the canonical history when it fits it, to the single
// accepted legacy variant it matches exactly otherwise, and to nothing else:
// a near-miss on checksum or an ambiguous match stays canonical and is
// refused as drift.
func TestMigrationHistoryResolvesOnlyExactVariants(t *testing.T) {
	base := variantStep(t, 1, "base", "SELECT 1")
	canonical := variantStep(t, 2, "composing", "SELECT 2")
	legacy := variantStep(t, 2, "replacing", "SELECT 3")
	legacyValidate := variantStep(t, 3, "replacing_validate", "SELECT 4")
	h := migrationHistory{namespace: "n", history: []migrations.Migration{base, canonical},
		variants: []migrationVariant{{steps: []migrations.Migration{base, legacy, legacyValidate}, held: 2}}}
	if got := h.resolve(nil); len(got.history) != 2 || got.history[1] != canonical {
		t.Fatal("a fresh ledger did not install the canonical history")
	}
	if got := h.resolve(variantRecords(t, base)); got.history[1] != canonical {
		t.Fatal("a shared prefix did not keep the canonical history")
	}
	if got := h.resolve(variantRecords(t, base, legacy)); len(got.history) != 3 || got.history[1] != legacy || got.variants != nil {
		t.Fatal("a ledger holding the legacy step did not resolve to its variant")
	}
	forged := variantStep(t, 2, "replacing", "SELECT 33")
	if got := h.resolve(variantRecords(t, base, forged)); got.history[1] != canonical {
		t.Fatal("a checksum mismatch was accepted as the legacy variant")
	}
	ambiguous := h
	ambiguous.variants = append(ambiguous.variants, migrationVariant{steps: []migrations.Migration{base, legacy}, held: 2})
	if got := ambiguous.resolve(variantRecords(t, base, legacy)); got.history[1] != canonical {
		t.Fatal("an ambiguous ledger resolved to one of two variants")
	}
	if _, err := migrations.BuildStatus(h.resolve(variantRecords(t, base, forged)).history, variantRecords(t, base, forged)); err == nil {
		t.Fatal("an unmatched ledger was not refused as drift")
	}
}
