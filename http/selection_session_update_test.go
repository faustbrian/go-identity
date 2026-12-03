package identityhttp_test

import (
	"net/http"
	"testing"
	"time"

	identityhttp "github.com/faustbrian/go-identity/http"
)

func TestSessionLabelUpdateSelectionRequiresCurrentStoredSynchronizer(t *testing.T) {
	policy := identityhttp.CSRFPolicy{Mode: identityhttp.CSRFSessionState, TokenHeader: "X-CSRF-Token", RefererFallback: identityhttp.RefererFallbackDeny}
	config := identityhttp.CanonicalOperationConfig{
		Owner: "identity/session", OperationID: "identity.session.update",
		Handler: http.NotFoundHandler(), MaximumSerializedBytes: 4096, CSRF: policy,
	}
	op, err := identityhttp.NewCanonicalOperation(config)
	if err != nil || op.Route.Method != http.MethodPost || op.Route.Path != "/v1/session/update" ||
		op.Route.CSRF != policy || op.Record.Idempotency != "keyed" || op.Record.RatePolicy != "rate.safe" {
		t.Fatal("label update must select the exact existing keyed operation and stored proof", err)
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
			t.Fatal("label update accepted an alternate synchronizer or origin profile")
		}
	}
}
