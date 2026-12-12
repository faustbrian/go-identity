package mfapostgres

import (
	"context"
	"testing"

	kernel "github.com/faustbrian/go-identity/postgres"
)

func TestUserAnonymizeRecoveryPageRejectsUnboundAdmission(t *testing.T) {
	selection := kernel.UserAnonymizeConsumerSelection{ID: "identity/mfa"}
	for _, page := range []UserAnonymizeRecoveryPage{{}, {AfterSetID: "invalid"}} {
		for _, ctx := range []context.Context{nil, context.Background()} {
			if got, err := EraseUserAnonymizeRecoveryPage(ctx, nil, kernel.UserAnonymizeCascadeScope{}, selection, page); err == nil || got != (UserAnonymizeRecoveryPageResult{}) {
				t.Fatal("missing current native admission produced recovery erasure authority", err)
			}
		}
	}
	selection.ID = "identity/session"
	if got, err := EraseUserAnonymizeRecoveryPage(context.Background(), nil, kernel.UserAnonymizeCascadeScope{}, selection, UserAnonymizeRecoveryPage{}); err == nil || got != (UserAnonymizeRecoveryPageResult{}) {
		t.Fatal("another consumer could select recovery-code erasure", err)
	}
}

func TestUserAnonymizeRecoveryMigrationPreservesNativeHistory(t *testing.T) {
	base := RecoveryMigrationSource{Base: TOTPFactorMigrationSource{Base: ContinuationMigrationSource{Base: MigrationSource{Version: 1}, Version: 2}, Version: 3}, Version: 4}
	before, err := base.Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	after, err := (UserAnonymizeRecoveryCodeErasureMigrationSource{Base: base, Version: 5}).Load(t.Context())
	if err != nil || len(after) != len(before)+1 {
		t.Fatal("optional native erasure history did not append", err)
	}
	for i, old := range before {
		if old.Version() != after[i].Version() || old.Name() != after[i].Name() || old.UpSQL() != after[i].UpSQL() || old.DownSQL() != after[i].DownSQL() || old.TransactionMode() != after[i].TransactionMode() {
			t.Fatal("original published recovery history was replaced")
		}
	}
	for _, source := range []UserAnonymizeRecoveryCodeErasureMigrationSource{{}, {Base: base, Version: 4}, {Base: base}} {
		if _, err := source.Load(t.Context()); err == nil {
			t.Fatal("missing or overlapping optional migration accepted")
		}
	}
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := (UserAnonymizeRecoveryCodeErasureMigrationSource{Base: base, Version: 5}).Load(canceled); err == nil {
		t.Fatal("canceled optional history load accepted")
	}
}
