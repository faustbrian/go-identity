package identityhttp_test

import (
	"net/http"
	"testing"

	identityhttp "github.com/faustbrian/go-identity/http"
)

func TestCanonicalSessionTokenPreparationRequiresOriginalSessionSynchronizer(t *testing.T) {
	policy := identityhttp.CSRFPolicy{
		Mode: identityhttp.CSRFSessionState, TokenHeader: "X-CSRF-Token",
		RefererFallback: identityhttp.RefererFallbackDeny,
	}
	config := identityhttp.CanonicalOperationConfig{
		Owner: "oauth-server/oidc", OperationID: "identity.oauth-server.session-token-prepare",
		Handler: http.NotFoundHandler(), MaximumSerializedBytes: 16384, CSRF: policy,
	}
	operation, err := identityhttp.NewCanonicalOperation(config)
	if err != nil {
		t.Fatal("select native session-token proof preparation", err)
	}
	if operation.Route.Method != http.MethodPost || operation.Route.Path != "/v1/oauth-server/session-token-prepare" ||
		operation.Route.CSRF != policy || operation.Record.Idempotency != "keyed" || operation.Route.RatePolicy != "rate.secret" {
		t.Fatal("proof preparation lost its original keyed browser-session profile")
	}
	feature, err := identityhttp.NewFeature(identityhttp.FeatureConfig{ID: config.Owner, Operations: []identityhttp.OperationDescriptor{operation}})
	if err != nil {
		t.Fatal(err)
	}
	if got, err := identityhttp.NewOperationDescriptors(identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}}); err != nil || len(got) != 1 {
		t.Fatal("selected proof preparation did not compose under its canonical owner", err)
	}

	for _, tc := range []struct {
		name   string
		policy identityhttp.CSRFPolicy
	}{
		{name: "no synchronizer", policy: identityhttp.CSRFPolicy{Mode: identityhttp.CSRFNone}},
		{name: "origin only", policy: identityhttp.CSRFPolicy{Mode: identityhttp.CSRFExactOrigin, RefererFallback: identityhttp.RefererFallbackDeny}},
		{name: "independent token age", policy: identityhttp.CSRFPolicy{Mode: identityhttp.CSRFSessionOriginAndToken, TokenHeader: "X-CSRF-Token", TokenMaximumAge: 1, RefererFallback: identityhttp.RefererFallbackDeny}},
		{name: "alternate header", policy: identityhttp.CSRFPolicy{Mode: identityhttp.CSRFSessionState, TokenHeader: "X-Other", RefererFallback: identityhttp.RefererFallbackDeny}},
		{name: "referer fallback", policy: identityhttp.CSRFPolicy{Mode: identityhttp.CSRFSessionState, TokenHeader: "X-CSRF-Token", RefererFallback: identityhttp.RefererFallbackSameOriginHTTPS}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			config.CSRF = tc.policy
			if _, err := identityhttp.NewCanonicalOperation(config); err == nil {
				t.Fatal("proof preparation admitted a different transport authority")
			}
		})
	}
}
