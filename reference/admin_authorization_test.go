package reference

import (
	"errors"
	"testing"

	authorization "github.com/faustbrian/go-authorization/v5"
)

func TestPermissionCheckOwnerRefusesRoleSets(t *testing.T) {
	var owner authorization.AuthorizationService = permissionCheckOnly{}
	_, err := owner.AdminUserRoleSet(t.Context(), authorization.AdminUserRoleSetRequest{})
	var failure *authorization.AdminUserRoleSetError
	if !errors.As(err, &failure) || failure.Kind() != authorization.AdminUserRoleSetForbidden {
		t.Fatal("the permission-check owner reached a role set", err)
	}
}
