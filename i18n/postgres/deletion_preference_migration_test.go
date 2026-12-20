package postgres

import (
	"context"
	"errors"
	"testing"

	migrations "github.com/faustbrian/go-migrations/v3"
)

func TestDeletionPreferenceMigrationIsExplicitForwardPhase(t *testing.T) {
	source := DeletionPreferenceMigrationSource{Version: 814}
	steps, err := source.Load(t.Context())
	if err != nil || len(steps) != 1 || steps[0].Version() != 814 || steps[0].Name() != "identity_i18n_deletion_preferences" || steps[0].TransactionMode() != migrations.TransactionModeDefault || steps[0].DownSQL() != "" {
		t.Fatal("selected deletion checkpoint phase changed history or downgrade policy", err)
	}
	if steps, err := source.Load(nil); err == nil || steps != nil {
		t.Fatal("nil migration context returned a partial history")
	}
	if steps, err := (DeletionPreferenceMigrationSource{}).Load(t.Context()); err == nil || steps != nil {
		t.Fatal("zero migration allocation silently selected a version")
	}
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	if steps, err := source.Load(canceled); !errors.Is(err, context.Canceled) || steps != nil {
		t.Fatal("canceled migration returned usable history", err)
	}
}
