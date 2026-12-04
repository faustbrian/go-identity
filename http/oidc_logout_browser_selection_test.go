package identityhttp_test

import (
	"net/http"
	"testing"

	identityhttp "github.com/faustbrian/go-identity/http"
)

func TestCanonicalOIDCLogoutSeparatesBrowserArrivalAndConfirmation(t *testing.T) {
	const owner = "oauth-server/oidc"
	destination := identityhttp.CSRFPolicy{Mode: identityhttp.CSRFBoundOrigin, RefererFallback: identityhttp.RefererFallbackDeny}
	sameOrigin := identityhttp.CSRFPolicy{Mode: identityhttp.CSRFExactOrigin, RefererFallback: identityhttp.RefererFallbackDeny}
	var descriptors []identityhttp.OperationDescriptor
	for _, spec := range []struct {
		id, method, path string
		csrf             identityhttp.CSRFPolicy
	}{
		{"identity.oauth-server.end-session", http.MethodGet, "/oauth2/end-session", destination},
		{"identity.oauth-server.end-session-form", http.MethodPost, "/oauth2/end-session", destination},
		{"identity.oauth-server.end-session-continue", http.MethodPost, "/oauth2/end-session/continue", sameOrigin},
	} {
		op, err := identityhttp.NewCanonicalOperation(identityhttp.CanonicalOperationConfig{
			Owner: owner, OperationID: spec.id, CSRF: spec.csrf, MaximumSerializedBytes: 32768,
			Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }),
		})
		if err != nil {
			t.Errorf("select %s: %v", spec.id, err)
			continue
		}
		if op.Route.Method != spec.method || op.Route.Path != spec.path || op.Record.RatePolicy != "rate.protocol" {
			t.Errorf("wrong canonical browser route or protocol quota for %s", spec.id)
		}
		descriptors = append(descriptors, op)
	}
	if t.Failed() {
		return
	}
	feature, err := identityhttp.NewFeature(identityhttp.FeatureConfig{ID: owner, Operations: descriptors})
	if err != nil {
		t.Fatal(err)
	}
	if got, err := identityhttp.NewOperationDescriptors(identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}}); err != nil || len(got) != 3 {
		t.Fatal("OIDC browser logout methods did not compose under one owner", err)
	}
}
