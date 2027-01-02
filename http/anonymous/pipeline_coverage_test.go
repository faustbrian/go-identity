package anonymoushttp_test

import (
	"errors"
	"net/http"
	"testing"

	identityhttp "github.com/faustbrian/go-identity/http"
	anonymoushttp "github.com/faustbrian/go-identity/http/anonymous"
)

func TestAnonymousRoutesRefuseAnInvalidMiddlewareRebind(t *testing.T) {
	signin, _, _ := signinFixture(t)
	deletion, _, _, _ := deletionFixture(t)
	sh, err := anonymoushttp.NewSigninHandler(signin)
	if err != nil {
		t.Fatal(err)
	}
	dh, err := anonymoushttp.NewDeletionHandler(deletion)
	if err != nil {
		t.Fatal(err)
	}
	for name, h := range map[string]http.Handler{"signin": sh, "deletion": dh} {
		bound, err := h.(interface {
			WithOperationMiddleware([]identityhttp.MiddlewareDescriptor) (http.Handler, error)
		}).WithOperationMiddleware([]identityhttp.MiddlewareDescriptor{{}})
		if bound != nil || !errors.Is(err, identityhttp.ErrInvalidInput) {
			t.Fatal("an invalid middleware descriptor bound an anonymous route", name, err)
		}
	}
}
