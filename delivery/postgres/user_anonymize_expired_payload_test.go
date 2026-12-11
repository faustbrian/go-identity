package postgres

import (
	"context"
	"errors"
	"testing"

	"github.com/faustbrian/go-identity/delivery"
	kernel "github.com/faustbrian/go-identity/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
)

func TestExpiredPayloadPrivacyIndexIsIndependentOfQueuedHistory(t *testing.T) {
	source := UserAnonymizeExpiredPayloadMigrationSource{Version: 32}
	history, err := source.Load(context.Background())
	if err != nil || len(history) != 1 {
		t.Fatal("expected only the added index step", err)
	}
	if history[0].Version() != 32 || history[0].TransactionMode() != migrations.TransactionModeNone || history[0].DownSQL() != "" {
		t.Fatal("expected a concurrent, forward-only index installation")
	}
	var missing UserAnonymizeExpiredPayloadMigrationSource
	if history, err := missing.Load(context.Background()); len(history) != 0 || !errors.Is(err, delivery.ErrInvalidInput) {
		t.Fatal("missing installation version was accepted", err)
	}
}

func TestExpiredPayloadPrivacyRequiresAConfiguredCleaner(t *testing.T) {
	var cleaner *UserAnonymizePayloadCleaner
	result, err := cleaner.EraseExpiredUncertain(context.Background(), kernel.UserAnonymizeCascadeScope{}, 1)
	if result != (UserAnonymizeExpiredPayloadResult{}) || !errors.Is(err, delivery.ErrInvalidInput) {
		t.Fatal("unconfigured cleaner accepted a call", err)
	}
}
