package reference

import (
	identity "github.com/faustbrian/go-identity"
	authorizationhttp "github.com/faustbrian/go-identity/http/authorization"
	"github.com/faustbrian/go-identity/session"
)

// AdminRoleSetOwnerForTest exposes the composed role set adapter, its
// session service and CSRF key, so a test can prepare an admission for one
// request and execute another through the real in-Work recheck.
func AdminRoleSetOwnerForTest(f FeatureSet, tenant identity.TenantID) (authorizationhttp.RoleSetOwner, *session.SessionService, session.CSRFKey, error) {
	native := f.state.features.adminAuthorization
	if native == nil {
		return nil, nil, session.CSRFKey{}, identity.InvalidInputError{Field: "reference_admin_authorization"}
	}
	owner, err := native.RoleSetOwner(tenant)
	return owner, native.sessions, native.csrf, err
}
