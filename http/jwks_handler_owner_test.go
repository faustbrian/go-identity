package identityhttp_test

import (
	"net/http"
	"testing"

	identityhttp "github.com/faustbrian/go-identity/http"
)

// The JWKS row names oauth-server as its one alternate handler owner: the
// OIDC child or an OAuth-only issuer may mount it, each as handler owner,
// while another row's secondary owner is still refused.
func TestJWKSAlternateHandlerOwner(t *testing.T) {
	handler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	for _, owner := range []identityhttp.ModuleID{"oauth-server/oidc", "oauth-server"} {
		op, err := identityhttp.NewCanonicalOperation(identityhttp.CanonicalOperationConfig{Owner: owner, OperationID: "identity.oauth-server.jwks", Handler: handler, CSRF: identityhttp.CSRFPolicy{Mode: identityhttp.CSRFNone}, MaximumSerializedBytes: 16384})
		if err != nil || op.Record.HandlerOwner != owner || len(op.Record.Owners) != 2 || op.Record.Owners[0] != "oauth-server/oidc" {
			t.Fatal("JWKS handler owner not mountable", owner, err)
		}
		f, err := identityhttp.NewFeature(identityhttp.FeatureConfig{ID: owner, Operations: []identityhttp.OperationDescriptor{op}})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := identityhttp.NewSelectedHandler(identityhttp.FeatureServices{Features: []identityhttp.Feature{f}}); err != nil {
			t.Fatal("JWKS handler owner not dispatchable", owner, err)
		}
	}
	if _, err := identityhttp.NewCanonicalOperation(identityhttp.CanonicalOperationConfig{Owner: "oauth-server", OperationID: "identity.oauth-server.device-token", Handler: handler, CSRF: identityhttp.CSRFPolicy{Mode: identityhttp.CSRFNone}, MaximumSerializedBytes: 16384}); err == nil {
		t.Fatal("a secondary owner without an alternate grant became transport authority")
	}
}
