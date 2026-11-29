package identityhttp_test

import (
	"net/http"
	"testing"

	identityhttp "github.com/faustbrian/go-identity/http"
)

func TestSessionRefreshSelectionRequiresOriginalSessionSynchronizer(t *testing.T) {
	policy := identityhttp.CSRFPolicy{
		Mode: identityhttp.CSRFSessionState, TokenHeader: "X-CSRF-Token",
		RefererFallback: identityhttp.RefererFallbackDeny,
	}
	config := identityhttp.CanonicalOperationConfig{
		Owner: "identity/session", OperationID: "identity.session.refresh",
		Handler: http.NotFoundHandler(), MaximumSerializedBytes: 4096, CSRF: policy,
	}
	operation, err := identityhttp.NewCanonicalOperation(config)
	if err != nil || operation.Route.CSRF != policy || operation.Record.Idempotency != "rotate" {
		t.Fatal("session refresh must be selectable with the exact session synchronizer and rotation policy", err)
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
				t.Fatal("session refresh admitted a different transport authority")
			}
		})
	}
}
