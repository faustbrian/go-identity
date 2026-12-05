package passwordpostgres

import (
	"context"
	"errors"
	"reflect"
	"testing"

	kernel "github.com/faustbrian/go-identity/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/jackc/pgx/v5"
)

// Borrowing the native transaction is part of the public contract: a caller
// must be able to roll back material together with its later consumer work.
var _ interface {
	StageUserAnonymizeMaterialErasure(context.Context, pgx.Tx, kernel.UserAnonymizeCascadeScope, UserAnonymizeMaterialSelection) (UserAnonymizeMaterialResult, error)
} = (*Repository)(nil)

func TestUserAnonymizeMaterialErasureRejectsUnusableWork(t *testing.T) {
	var repository *Repository
	got, err := repository.StageUserAnonymizeMaterialErasure(t.Context(), nil, kernel.UserAnonymizeCascadeScope{}, UserAnonymizeMaterialSelection{})
	if err == nil || got != (UserAnonymizeMaterialResult{}) {
		t.Fatal("unusable work returned a staged erasure")
	}
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	got, err = repository.StageUserAnonymizeMaterialErasure(canceled, nil, kernel.UserAnonymizeCascadeScope{}, UserAnonymizeMaterialSelection{})
	if err == nil || got != (UserAnonymizeMaterialResult{}) {
		t.Fatal("canceled work returned a staged erasure")
	}
}

func TestUserAnonymizeMaterialMigrationRetainsNativeHistory(t *testing.T) {
	ctx := t.Context()
	base := MigrationSource{}
	before, err := base.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	source := UserAnonymizeMaterialMigrationSource{Base: base, AddVersion: 40, ValidateVersion: 41, CutoverVersion: 42}
	history, err := source.Load(ctx)
	if err != nil || len(history) != len(before)+3 || !reflect.DeepEqual(before, history[:len(before)]) {
		t.Fatal("material erasure replaced installed native history", err)
	}
	for i, version := range []migrations.Version{40, 41, 42} {
		step := history[len(before)+i]
		if step.Version() != version || step.DownSQL() != "" || step.TransactionMode() != migrations.TransactionModeDefault {
			t.Fatal("material migration lost separate forward-only phases")
		}
	}
	again, err := source.Load(ctx)
	if err != nil || !reflect.DeepEqual(history, again) {
		t.Fatal("material migration identity changed on replay", err)
	}
	for _, invalid := range []UserAnonymizeMaterialMigrationSource{
		{}, {Base: base, AddVersion: 8, ValidateVersion: 41, CutoverVersion: 42},
		{Base: base, AddVersion: 40, ValidateVersion: 40, CutoverVersion: 42},
		{Base: base, AddVersion: 40, ValidateVersion: 41, CutoverVersion: 41},
	} {
		if got, err := invalid.Load(ctx); err == nil || got != nil {
			t.Fatal("invalid material migration returned a partial history")
		}
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if got, err := source.Load(canceled); !errors.Is(err, context.Canceled) || got != nil {
		t.Fatal("material migration swallowed cancellation", err)
	}
}
