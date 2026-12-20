package postgres_test

import (
	"errors"
	"testing"

	"github.com/faustbrian/go-identity/apikey"
	apikeypg "github.com/faustbrian/go-identity/apikey/postgres"
)

func TestLegacyPermissionReductionStoreRejectsAbsentNativeOwner(t *testing.T) {
	store, err := apikeypg.NewLegacyPermissionReductionStore(nil, apikeypg.PermissionReductionStoreConfig{TenantID: "tenant-a", UserID: "user-a", ActorID: "maintenance", ActorPolicyNamespace: "apikey-maintenance"})
	if !errors.Is(err, apikey.ErrInvalid) || store != nil {
		t.Fatal("legacy maintenance accepted an absent native owner")
	}
}
