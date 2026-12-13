package identityhttp_test

import (
	"net/http"
	"testing"
	"time"

	identityhttp "github.com/faustbrian/go-identity/http"
)

func TestSessionRevokeOneSelectionRequiresExactStoredSynchronizerProfile(t *testing.T) {
	policy := identityhttp.CSRFPolicy{Mode: identityhttp.CSRFSessionState, TokenHeader: "X-CSRF-Token", RefererFallback: identityhttp.RefererFallbackDeny}
	config := identityhttp.CanonicalOperationConfig{Owner: "identity/session", OperationID: "identity.session.revoke-one", Handler: http.NotFoundHandler(), CSRF: policy, MaximumSerializedBytes: 4096}
	op, err := identityhttp.NewCanonicalOperation(config)
	if err != nil {
		t.Fatal("owned session revocation rejected the original stored synchronizer", err)
	}
	if op.Record.OperationID != config.OperationID || op.Record.Idempotency != "repeat" || op.Record.RatePolicy != "rate.secret" || op.Record.Access != "session" || op.Record.CSRFOrigin != policy || op.Route.CSRF != policy {
		t.Fatal("session revocation changed canonical identity, authority, repeat or rate policy")
	}
	if _, err := identityhttp.NewFeature(identityhttp.FeatureConfig{ID: "identity/session", Operations: []identityhttp.OperationDescriptor{op}}); err != nil {
		t.Fatal("session revocation could not enter feature composition", err)
	}
	for _, variant := range []identityhttp.CSRFPolicy{
		{},
		{Mode: identityhttp.CSRFNone},
		{Mode: identityhttp.CSRFExactOrigin, RefererFallback: identityhttp.RefererFallbackDeny},
		{Mode: identityhttp.CSRFSessionOriginAndToken, TokenHeader: "X-CSRF-Token", TokenMaximumAge: time.Minute, RefererFallback: identityhttp.RefererFallbackDeny},
		{Mode: identityhttp.CSRFSessionState, TokenHeader: "X-Other", RefererFallback: identityhttp.RefererFallbackDeny},
		{Mode: identityhttp.CSRFSessionState, TokenHeader: "X-CSRF-Token", TokenMaximumAge: time.Minute, RefererFallback: identityhttp.RefererFallbackDeny},
		{Mode: identityhttp.CSRFSessionState, TokenHeader: "X-CSRF-Token", RefererFallback: identityhttp.RefererFallbackSameOriginHTTPS},
	} {
		config.CSRF = variant
		if _, err := identityhttp.NewCanonicalOperation(config); err == nil {
			t.Fatalf("session revocation accepted incompatible CSRF profile %+v", variant)
		}
	}
}
