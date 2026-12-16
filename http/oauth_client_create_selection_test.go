package identityhttp_test

import (
	"net/http"
	"testing"
	"time"

	identityhttp "github.com/faustbrian/go-identity/http"
)

func TestOAuthClientCreateSelectsOriginalStoredSynchronizer(t *testing.T) {
	const create = "identity.oauth-server.client-create"
	stored := identityhttp.CSRFPolicy{Mode: identityhttp.CSRFSessionState, TokenHeader: "X-CSRF-Token", RefererFallback: identityhttp.RefererFallbackDeny}
	defaultPolicy := identityhttp.CSRFPolicy{Mode: identityhttp.CSRFSessionOriginAndToken, TokenHeader: "X-CSRF-Token", TokenMaximumAge: time.Minute, RefererFallback: identityhttp.RefererFallbackDeny}
	build := func(id string, policy identityhttp.CSRFPolicy) (identityhttp.OperationDescriptor, error) {
		return identityhttp.NewCanonicalOperation(identityhttp.CanonicalOperationConfig{
			Owner: "oauth-server", OperationID: id, Handler: http.NotFoundHandler(), CSRF: policy, MaximumSerializedBytes: 4096,
		})
	}
	for _, policy := range []identityhttp.CSRFPolicy{stored, defaultPolicy} {
		op, err := build(create, policy)
		if err != nil {
			t.Fatalf("client creation rejected CSRF mode %d: %v", policy.Mode, err)
		}
		feature, err := identityhttp.NewFeature(identityhttp.FeatureConfig{ID: "oauth-server", Operations: []identityhttp.OperationDescriptor{op}})
		if err != nil {
			t.Fatal("configure client creation operation", err)
		}
		ops, err := identityhttp.NewOperationDescriptors(identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
		if err != nil || len(ops) != 1 {
			t.Fatal("compose selected client creation", err)
		}
		got := ops[0]
		wantAuthorization := identityhttp.RouteAuthorization{Access: "authorized user/org/admin", Policy: "administrative policy: authorized user/org/admin"}
		if got.Route.Method != http.MethodPost || got.Route.Path != "/v1/oauth-server/client-create" ||
			got.Route.CSRF != policy || got.Route.RatePolicy != "rate.admin" || got.Route.Authorization != wantAuthorization ||
			got.Record.CSRFOrigin != policy || got.Record.Idempotency != "keyed" || got.Record.Authorization != wantAuthorization ||
			got.Record.OperationID != create || got.Record.OpenAPIOperationID != create {
			t.Fatal("client creation changed the canonical route, rate, key or selected CSRF policy")
		}
	}
	for _, invalid := range []identityhttp.CSRFPolicy{
		{Mode: identityhttp.CSRFNone},
		{Mode: identityhttp.CSRFSessionState, TokenHeader: "X-Other-Token", RefererFallback: identityhttp.RefererFallbackDeny},
		{Mode: identityhttp.CSRFSessionState, TokenHeader: "X-CSRF-Token", TokenMaximumAge: time.Minute, RefererFallback: identityhttp.RefererFallbackDeny},
		{Mode: identityhttp.CSRFSessionState, TokenHeader: "X-CSRF-Token", RefererFallback: identityhttp.RefererFallbackSameOriginHTTPS},
	} {
		if _, err := build(create, invalid); err == nil {
			t.Fatal("client creation accepted a different CSRF policy")
		}
	}
	if _, err := build("identity.oauth-server.client-delete", stored); err == nil {
		t.Fatal("client creation changed the separate client deletion profile")
	}
}
