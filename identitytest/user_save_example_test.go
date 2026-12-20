package identitytest_test

import (
	"context"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/identitytest"
)

func ExampleIdentitytestUserSave() {
	// The disposable fixture already owns this service, authorized context,
	// command ID and observed version. Use the same input for an exact retry.
	save := func(t testing.TB, ctx context.Context, profiles *identity.ProfileService, tenant identity.TenantID, subject authorization.DecisionContext, key identity.CommandID, schema uint32, version uint64) (identity.ProfileUpdateResult, error) {
		return identitytest.IdentitytestUserSave(t, ctx, profiles, identitytest.UserSaveRequest{
			TenantID: tenant, Context: subject, IdempotencyKey: key,
			SchemaVersion: schema, ExpectedVersion: version, Name: "Synthetic Updated Name",
		})
	}
	_ = save
}
