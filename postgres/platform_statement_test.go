package postgres

import (
	"fmt"
	"testing"

	authorization "github.com/faustbrian/go-authorization/v5"
	identity "github.com/faustbrian/go-identity"
)

func TestPlatformStatementIDIsStableAndDomainSeparated(t *testing.T) {
	command := identity.CommandID("AQEBAQEBAQEBAQEBAQEBAQ")
	id := platformStatementID("deployment-a", command)
	if _, err := authorization.NewStatementID(string(id)); err != nil {
		t.Fatal("derived ID is not canonical", id)
	}
	if platformStatementID("deployment-a", command) != id || platformStatementID("deployment-b", command) == id || platformStatementID("deployment-a", "AwEBAQEBAQEBAQEBAQEBAQ") == id {
		t.Fatal("derived ID is not a function of the deployment and command")
	}
	for _, action := range platformBuiltinActions {
		if platformStatementID("deployment-a", command) == platformBuiltinStatementID(action) {
			t.Fatal("derived ID collides with a built-in statement")
		}
	}
}

func TestPlatformCatalogServiceConfigRedactsAndRefusesInvalid(t *testing.T) {
	if got := fmt.Sprintf("%v %+v", PlatformCatalogServiceConfig{KeyAuthority: [32]byte{7}}, PlatformCatalogServiceConfig{}); got != "postgres.PlatformCatalogServiceConfig(redacted) postgres.PlatformCatalogServiceConfig(redacted)" {
		t.Fatal("config not redacted", got)
	}
	if _, err := NewPlatformCatalogService(nil, nil, PlatformCatalogServiceConfig{}); err == nil {
		t.Fatal("invalid service accepted")
	}
}

func TestPlatformCatalogOperationsAuthorizeOnThePlatformResource(t *testing.T) {
	for _, id := range []string{platformStatementCreateAction, platformStatementUpdateAction} {
		if !platformCatalogOperation(id) {
			t.Fatal("platform catalog operation not recognized", id)
		}
	}
	if platformCatalogOperation(adminUserRoleSetAction) {
		t.Fatal("admin role set treated as a platform catalog operation")
	}
}
