package identityhttp_test

import (
	"net/http"
	"testing"
	"time"

	identityhttp "github.com/faustbrian/go-identity/http"
)

func TestDeletionRoutesSelectOriginalSessionSynchronizer(t *testing.T) {
	policy := identityhttp.CSRFPolicy{Mode: identityhttp.CSRFSessionState, TokenHeader: "X-CSRF-Token", RefererFallback: identityhttp.RefererFallbackDeny}
	for _, route := range []struct{ id, path, idempotency string }{
		{"identity.deletion.request", "/v1/deletion/request", "keyed"},
		{"identity.deletion.confirm", "/v1/deletion/confirm", "once"},
	} {
		config := identityhttp.CanonicalOperationConfig{Owner: "identity", OperationID: route.id, Handler: http.NotFoundHandler(), MaximumSerializedBytes: 16384, CSRF: policy}
		operation, err := identityhttp.NewCanonicalOperation(config)
		if err != nil {
			t.Fatal(route.id, "not selectable with the original session synchronizer", err)
		}
		if operation.Route.Method != http.MethodPost || operation.Route.Path != route.path || operation.Route.CSRF != policy || operation.Record.Idempotency != route.idempotency || operation.Route.RatePolicy != "rate.secret" {
			t.Fatal(route.id, "changed its secret profile")
		}
		for _, other := range []identityhttp.CSRFPolicy{
			{Mode: identityhttp.CSRFNone},
			{Mode: identityhttp.CSRFExactOrigin, RefererFallback: identityhttp.RefererFallbackDeny},
			{Mode: identityhttp.CSRFSessionOriginAndToken, TokenHeader: "X-CSRF-Token", TokenMaximumAge: time.Minute, RefererFallback: identityhttp.RefererFallbackDeny},
			{Mode: identityhttp.CSRFSessionState, TokenHeader: "X-Other", RefererFallback: identityhttp.RefererFallbackDeny},
			{Mode: identityhttp.CSRFSessionState, TokenHeader: "X-CSRF-Token", RefererFallback: identityhttp.RefererFallbackSameOriginHTTPS},
		} {
			config.CSRF = other
			if _, err := identityhttp.NewCanonicalOperation(config); err == nil {
				t.Fatal(route.id, "admitted another transport authority", other)
			}
		}
	}
}
