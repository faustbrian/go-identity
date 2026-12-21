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
