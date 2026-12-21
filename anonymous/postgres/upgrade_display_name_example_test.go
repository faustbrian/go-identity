package anonymouspostgres_test

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/anonymous"
	anonymouspg "github.com/faustbrian/go-identity/anonymous/postgres"
	database "github.com/faustbrian/go-postgres"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
)

func ExampleNewUpgradeServiceWithDisplayNameTransfer() {
	// This consumer borrows the actual native owners and original request. The
	// source/target schemas must already be registered in their real storage.
	upgrade := func(ctx context.Context, pool *database.Pool, config anonymouspg.UpgradeConfig, keys *keyring.Provider, source, target identity.AttributeSchema, request anonymous.UpgradeRequest) (anonymous.UpgradeResult, error) {
		service, err := anonymouspg.NewUpgradeServiceWithDisplayNameTransfer(pool, config, keys, anonymouspg.DisplayNameTransferConfig{SourceSchema: source, SourceField: "display_name", TargetSchema: target})
		if err != nil {
			return anonymous.UpgradeResult{}, err
		}
		request.Plan.Conflicts = []anonymous.Conflict{
			{Field: "profile.display_name", Disposition: anonymous.KeepSource},
			{Field: "identifier.email", Disposition: anonymous.KeepTarget},
		}
		return service.Upgrade(ctx, request)
	}
	_ = upgrade
}
