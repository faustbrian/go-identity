package identitytest_test

import (
	"context"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/identitytest"
)

func ExampleIdentitytestUserCreate() {
	// The disposable fixture already owns this service, authorized request
	// and bounded cleanup. No credential or policy is created by the helper.
	create := func(t testing.TB, ctx context.Context, service *identity.UserCreationService, original identity.UserCreateRequest) (identity.UserCreateResult, error) {
		return identitytest.IdentitytestUserCreate(t, ctx, service, identitytest.UserCreateRequest(original))
	}
	_ = create
}

func ExampleIdentitytestUserDelete() {
	// The fixture already owns this native deletion owner, the authorized
	// administrator and the target's current versions.
	remove := func(t testing.TB, ctx context.Context, deleter identitytest.UserDeleter, original identity.AdminUserDeleteRequest) (identity.AdminUserDeleteResult, error) {
		return identitytest.IdentitytestUserDelete(t, ctx, deleter, identitytest.UserDeleteRequest(original))
	}
	_ = remove
}
