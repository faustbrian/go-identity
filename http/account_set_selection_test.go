package identityhttp_test

import (
	"net/http"
	"testing"

	identityhttp "github.com/faustbrian/go-identity/http"
)

func TestAccountSetSelectionRequiresExactStoredSynchronizerProfile(t *testing.T) {
	policy := identityhttp.CSRFPolicy{Mode: identityhttp.CSRFSessionState, TokenHeader: "X-CSRF-Token", RefererFallback: identityhttp.RefererFallbackDeny}
	config := identityhttp.CanonicalOperationConfig{Owner: "identity/session", OperationID: "identity.session.select-active", Handler: http.NotFoundHandler(), CSRF: policy, MaximumSerializedBytes: 4096}
	op, err := identityhttp.NewCanonicalOperation(config)
	if err != nil || op.Record.Idempotency != "keyed" || op.Record.RatePolicy != "rate.secret" || op.Record.CSRFOrigin != policy {
		t.Fatal("account selection lost its exact keyed, stored-CSRF and rate policy", err)
	}
	for _, variant := range []identityhttp.CSRFPolicy{
		{},
		{Mode: identityhttp.CSRFExactOrigin, RefererFallback: identityhttp.RefererFallbackDeny},
		{Mode: identityhttp.CSRFSessionState, TokenHeader: "X-Other", RefererFallback: identityhttp.RefererFallbackDeny},
		{Mode: identityhttp.CSRFSessionState, TokenHeader: "X-CSRF-Token", RefererFallback: identityhttp.RefererFallbackSameOriginHTTPS},
	} {
		config.CSRF = variant
		if _, err := identityhttp.NewCanonicalOperation(config); err == nil {
			t.Fatal("account selection accepted a weaker or incompatible CSRF profile")
		}
	}
}
