package otphttp

import (
	"errors"
	"net/http"
	"testing"

	identityhttp "github.com/faustbrian/go-identity/http"
)

// A zero or nil pipeline binds nothing: middleware cannot resurrect an
// unconstructed route.
func TestResetAndCheckPipelinesRefuseUnconstructedBinding(t *testing.T) {
	var reset *passwordResetPipeline
	var check *checkPipeline
	for name, bind := range map[string]func() (any, error){
		"nil reset":  func() (any, error) { return reset.WithOperationMiddleware(nil) },
		"zero reset": func() (any, error) { return (&passwordResetPipeline{}).WithOperationMiddleware(nil) },
		"nil check":  func() (any, error) { return check.WithOperationMiddleware(nil) },
		"zero check": func() (any, error) { return (&checkPipeline{}).WithOperationMiddleware(nil) },
	} {
		h, err := bind()
		if !errors.Is(err, identityhttp.ErrInvalidInput) {
			t.Fatal("an unconstructed pipeline bound middleware", name, err)
		}
		if handler, _ := h.(http.Handler); handler != nil {
			t.Fatal("an unconstructed pipeline returned a handler", name)
		}
	}
}
