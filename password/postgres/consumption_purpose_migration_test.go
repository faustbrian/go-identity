package passwordpostgres

import (
	"context"
	"errors"
	"strings"
	"testing"

	password "github.com/faustbrian/go-identity/password"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// The runtime purpose history refuses unknown purposes and bad allocations,
// and its SQL depends only on the purpose: two allocations of one purpose
// share every step body, and two purposes differ.
func TestConsumptionPurposeMigrationSQLDependsOnlyOnPurpose(t *testing.T) {
	load := func(purpose string, add, validate, cutover migrations.Version) ([]migrations.Migration, error) {
		return ConsumptionPurposeMigrationSource{Purpose: purpose, AddVersion: add, ValidateVersion: validate, CutoverVersion: cutover}.Load(t.Context())
	}
	for name, bad := range map[string]ConsumptionPurposeMigrationSource{
		"unknown purpose":    {Purpose: "identity.password.change", AddVersion: 1, ValidateVersion: 2, CutoverVersion: 3},
		"zero add":           {Purpose: "identity.user.anonymize", ValidateVersion: 2, CutoverVersion: 3},
		"validate not after": {Purpose: "identity.user.anonymize", AddVersion: 2, ValidateVersion: 2, CutoverVersion: 3},
		"cutover not after":  {Purpose: "identity.user.anonymize", AddVersion: 1, ValidateVersion: 3, CutoverVersion: 3},
	} {
		if history, err := bad.Load(t.Context()); history != nil || !errors.Is(err, password.ErrPasswordWork) {
			t.Fatal("invalid runtime purpose history accepted", name, err)
		}
	}
	var nilContext context.Context
	if history, err := (ConsumptionPurposeMigrationSource{Purpose: "identity.user.anonymize", AddVersion: 1, ValidateVersion: 2, CutoverVersion: 3}).Load(nilContext); history != nil || err == nil {
		t.Fatal("nil context accepted")
	}
	first, err := load("identity.user.anonymize", 1, 2, 3)
	if err != nil || len(first) != 3 {
		t.Fatal(err)
	}
	later, err := load("identity.user.anonymize", 40, 50, 60)
	if err != nil || len(later) != 3 {
		t.Fatal(err)
	}
	other, err := load("identity.deletion.request", 1, 2, 3)
	if err != nil {
		t.Fatal(err)
	}
	for i := range first {
		if first[i].UpSQL() != later[i].UpSQL() || first[i].Name() != later[i].Name() {
			t.Fatal("step body depends on its allocation", i)
		}
		if first[i].UpSQL() == other[i].UpSQL() || first[i].Name() == other[i].Name() {
			t.Fatal("two purposes share a step", i)
		}
		if !strings.Contains(first[i].UpSQL(), "lock_timeout='2s'") || len(first[i].Name()) > 63 {
			t.Fatal("step lacks its lock bound or has an overlong name", first[i].Name())
		}
	}
	if !strings.Contains(first[0].UpSQL(), "'identity.user.anonymize'") || strings.Contains(first[0].UpSQL(), "@") {
		t.Fatal("purpose not bound into the add step")
	}
}
