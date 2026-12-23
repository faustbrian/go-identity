package postgres

import (
	"fmt"
	"strings"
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

func TestPlatformGlobalRefusesControlCharacters(t *testing.T) {
	for _, id := range []string{"", "a\x00b", "a\nb", "a\x7fb", "a\u0085b", "\xff", strings.Repeat("a", 129)} {
		if validPlatformGlobal(id) {
			t.Fatalf("global authority %q accepted", id)
		}
	}
	if !validPlatformGlobal("deployment-a") {
		t.Fatal("plain global authority refused")
	}
}

func TestPlatformFailureCodesStayWithPlatformOperations(t *testing.T) {
	statement := platformOperation(platformStatementCreateAction)
	for _, code := range []FeatureFailureCode{FeatureFailurePlatformCatalogMoved, FeatureFailurePlatformActorMoved} {
		if !code.valid() || !featureFailureCodeAllowed(statement, code) || featureFailureCodeAllowed(adminUserRoleSetOperation(), code) || !userFailureCode(code) || userFailureSubject(statement) != platformStatementRecord || userFailureSubject(platformOperation(platformRoleUpdateAction)) != platformRoleRecord {
			t.Fatal("platform code scope", code)
		}
	}
	if featureFailureCodeAllowed(statement, FeatureFailureAdminRoleCatalogMoved) || featureFailureCodeAllowed(statement, FeatureFailureConflict) {
		t.Fatal("platform operation accepted a foreign code")
	}
	forged := statement
	forged.SchemaVersion = 2
	if featureFailureCodeAllowed(forged, FeatureFailurePlatformCatalogMoved) {
		t.Fatal("platform code accepted for another schema")
	}
}
