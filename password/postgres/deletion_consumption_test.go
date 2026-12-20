package passwordpostgres

import (
	"context"
	"strings"
	"testing"
)

func TestDeletionConsumptionMigrationPreservesNativeOneUse(t *testing.T) {
	base, err := (MigrationSource{}).Load(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	got, err := (DeletionConsumptionMigrationSource{Base: MigrationSource{}, AddVersion: 101, ValidateVersion: 102, CutoverVersion: 103}).Load(context.Background())
	if err != nil || len(got) != len(base)+3 {
		t.Fatal("deletion consumption history missing", err)
	}
	for i, m := range base {
		if got[i] != m {
			t.Fatal("changed native password history")
		}
	}
	if !strings.Contains(got[len(base)].UpSQL(), "'identity.deletion.request'") || strings.Contains(got[len(base)].UpSQL(), "DROP CONSTRAINT") {
		t.Fatal("deletion marker unavailable or legacy guard removed early")
	}
	if !strings.Contains(got[len(base)+2].UpSQL(), "DROP CONSTRAINT reauthentication_consumption_complete") {
		t.Fatal("validated cutover missing")
	}
}
