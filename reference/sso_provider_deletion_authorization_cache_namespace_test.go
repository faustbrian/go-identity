package reference

import (
	"context"
	"database/sql"
	"testing"

	migrationdb "github.com/faustbrian/go-migrations/v3/postgres"
)

func TestSSOProviderDeletionAuthorizationCacheHistoriesSelectNativeBackend(t *testing.T) {
	// These native constructors borrow, but never invoke, the supplied database.
	// A zero DB acquires no connection or goroutine; any accidental I/O fails.
	backend, err := migrationdb.New(new(sql.DB))
	if err != nil {
		t.Fatal(err)
	}
	for _, source := range []func(context.Context) (migrationHistory, error){
		organizationProviderRolesMigrationHistory,
		ssoProviderDeletionSCIMConsumerHistory,
		ssoProviderDeletionSCIMOrganizationConsumerHistory,
		ssoProviderDeletionSSOConsumerHistory,
		ssoProviderDeletionAuthorizationCacheConsumerHistory,
	} {
		history, err := source(t.Context())
		if err != nil {
			t.Fatal("load selected native history", err)
		}
		t.Run(history.namespace, func(t *testing.T) {
			selected, err := backend.ForNamespace(history.namespace)
			if err != nil || selected == nil {
				t.Fatal("selected history cannot reach native migration discovery", err)
			}
		})
	}
}
