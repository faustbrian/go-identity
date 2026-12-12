//go:build integration

package passwordpostgres

import (
	"context"
	"reflect"
	"testing"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	database "github.com/faustbrian/go-postgres"
)

// The real keyed-request fixture calls this at each held, retained-input,
// disposed-output and disposed-input checkpoint. No protected issuance is
// synthesized: the grant, original claim and committed plan belong to its
// genuine request. Input disposition must never be inferred by this reader.
func testNativePhoneResetRequestInputOrigins(t *testing.T, ctx context.Context, pool *database.Pool, config Config, scope kernel.UserAnonymizeCascadeScope, selection UserAnonymizeMaterialSelection, original identity.CommandID, held bool) {
	t.Helper()
	repository, err := NewRepository(pool, config)
	if err != nil {
		t.Fatal(err)
	}
	tx, err := pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	got, err := repository.ListUserAnonymizePhoneResetRequestInputOrigins(ctx, tx, scope, selection, UserAnonymizePhoneResetRequestOriginPage{Limit: 1})
	want := UserAnonymizePhoneResetRequestInputOrigins{Commands: []identity.CommandID{original}, NextCursor: original, Drained: true}
	if held {
		want = UserAnonymizePhoneResetRequestInputOrigins{Held: true}
	}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatal("genuine original input candidate depended on output presence or input disposition", err)
	}
	if held {
		return
	}
	got, err = repository.ListUserAnonymizePhoneResetRequestInputOrigins(ctx, tx, scope, selection, UserAnonymizePhoneResetRequestOriginPage{After: original, Limit: 1})
	if err != nil || !reflect.DeepEqual(got, UserAnonymizePhoneResetRequestInputOrigins{Drained: true}) {
		t.Fatal("genuine original input candidate cursor failed to drain", err)
	}
}
