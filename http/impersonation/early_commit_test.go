package impersonationhttp_test

import (
	"errors"
	"testing"
	"time"

	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/http/deliverytest"
	impersonationhttp "github.com/faustbrian/go-identity/http/impersonation"
)

// Impersonation operations take no operation middleware: composing them with
// any is refused, so no middleware can commit a start response early and
// strand the child credential while the body claims it was issued. If they
// ever bind, start needs the early-commit custody the other credential
// bindings have.
func TestImpersonationRefusesOperationMiddleware(t *testing.T) {
	config := startConfig(&startPort{t: t})
	feature, err := impersonationhttp.NewStartFeature(config)
	if err != nil {
		t.Fatal(err)
	}
	policy := identityhttp.TransportPolicy{Network: config.Network, HandlerTimeout: time.Second, Document: identityhttp.DocumentConfig{Title: "Identity", Version: "1"}}
	// The same composition without middleware succeeds, so a refusal below
	// is the middleware's, not the configuration's.
	if _, _, err := identityhttp.NewRouter(policy, feature.Operations(), nil); err != nil {
		t.Fatal("impersonation operations did not compose", err)
	}
	for _, write := range []deliverytest.Write{deliverytest.Flush, deliverytest.Stream, deliverytest.FlushError} {
		_, _, err := identityhttp.NewRouter(policy, feature.Operations(), deliverytest.EarlyWrite("identity/impersonation", write))
		if !errors.Is(err, identityhttp.ErrInvalidInput) {
			t.Fatal(write, "impersonation accepted operation middleware", err)
		}
	}
}
