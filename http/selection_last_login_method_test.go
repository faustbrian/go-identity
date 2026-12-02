package identityhttp_test

import (
	"net/http"
	"testing"

	identityhttp "github.com/faustbrian/go-identity/http"
)

func TestLastMethodClearCanonicalStoredSynchronizer(t *testing.T) {
	c := identityhttp.CanonicalOperationConfig{
		Owner: "identity/session", OperationID: "identity.session.last-method-clear", MaximumSerializedBytes: 512,
		Handler: http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}),
		CSRF:    identityhttp.CSRFPolicy{Mode: identityhttp.CSRFSessionState, TokenHeader: "X-CSRF-Token", RefererFallback: identityhttp.RefererFallbackDeny},
	}
	op, err := identityhttp.NewCanonicalOperation(c)
	if err != nil || op.Route.Method != http.MethodPost || op.Route.Path != "/v1/session/last-method-clear" || op.Record.RatePolicy != "rate.safe" || op.Record.Idempotency != "repeat" || op.Route.CSRF != c.CSRF {
		t.Fatal("the exact browser-local clear profile was not selected", err)
	}
	for _, policy := range []identityhttp.CSRFPolicy{
		{Mode: identityhttp.CSRFNone},
		{Mode: identityhttp.CSRFExactOrigin, RefererFallback: identityhttp.RefererFallbackDeny},
		{Mode: identityhttp.CSRFSessionState, TokenHeader: "Other-Token", RefererFallback: identityhttp.RefererFallbackDeny},
		{Mode: identityhttp.CSRFSessionState, TokenHeader: "X-CSRF-Token", RefererFallback: identityhttp.RefererFallbackSameOriginHTTPS},
	} {
		wrong := c
		wrong.CSRF = policy
		if _, err := identityhttp.NewCanonicalOperation(wrong); err == nil {
			t.Fatal("clear accepted a weaker browser policy")
		}
	}
	for _, id := range []string{"identity.session.last-method-get", "identity.session.last-method-check", "identity.session.last-method-record"} {
		wrong := c
		wrong.OperationID = id
		if _, err := identityhttp.NewCanonicalOperation(wrong); err == nil {
			t.Fatal("unrelated operation accepted the clear profile")
		}
	}
}
