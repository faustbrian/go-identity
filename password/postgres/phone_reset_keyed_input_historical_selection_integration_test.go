//go:build integration

package passwordpostgres

import (
	"context"
	"testing"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	database "github.com/faustbrian/go-postgres"
)

func proveNativeHistoricalPhoneResetRequestRange(t *testing.T, ctx context.Context, pool *database.Pool, fresh func() *PhonePasswordResetRequestService, scope kernel.UserAnonymizeCascadeScope, selection kernel.UserAnonymizePhoneResetRequestInputSelection, original identity.CommandID, history []migrations.Migration, retained func() [32]byte) {
	t.Helper()
	base := phoneResetMigrationHistory(func(ctx context.Context) ([]migrations.Migration, error) {
		return append([]migrations.Migration(nil), history...), ctx.Err()
	})
	steps, err := (kernel.UserAnonymizePhoneResetRequestHistoricalInputSelectionMigrationSource{Base: base, Version: 548}).Load(ctx)
	if err != nil || len(steps) != len(history)+1 {
		t.Fatal("load the optional historical range after exact native cutoff and retirement history", err)
	}
	index := steps[len(steps)-1]
	if index.TransactionMode() != migrations.TransactionModeNone {
		t.Fatal("historical range index must run outside a transaction")
	}
	if _, err := pool.Raw().Exec(ctx, index.UpSQL()); err != nil {
		t.Fatal("install the optional native historical range outside a transaction", err)
	}
	baseline := retained()
	var zero kernel.UserAnonymizePhoneResetRequestHistoricalInputCursor
	observe := func(candidate kernel.UserAnonymizeCascadeScope, denied bool) {
		t.Helper()
		tx, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		page, err := fresh().ObserveHistoricalResetRequestInputs(ctx, tx, candidate, selection, zero, 1)
		if denied {
			if err == nil || page.Held || page.More || page.Next != zero || len(page.Originals) != 0 {
				t.Fatal("foreign admission returned an actionable native historical range", err)
			}
			return
		}
		if err != nil || page.Held || page.More || page.Next != zero || len(page.Originals) != 1 || page.Originals[0] != original {
			t.Fatal("native Password range did not authenticate the genuine sealed historical recipient", err)
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatal("finish observation before exact separate retirement", err)
		}
	}
	observe(scope, false)
	foreign := scope
	foreign.UserID = identity.UserID(signinTestUser)
	observe(foreign, true)
	if retained() != baseline {
		t.Fatal("range observation or foreign admission changed original input custody")
	}
}
