package identityhttp

import (
	"net/http"
	"testing"
)

func TestProviderAccessTokenSelectsExactStoredSessionCSRF(t *testing.T) {
	c := CanonicalOperationConfig{
		Owner: "identity/oauth", OperationID: "identity.account.access-token",
		Handler: http.NotFoundHandler(), MaximumSerializedBytes: 16384,
		CSRF: CSRFPolicy{Mode: CSRFSessionState, TokenHeader: "X-CSRF-Token", RefererFallback: RefererFallbackDeny},
	}
	op, err := NewCanonicalOperation(c)
	if err != nil {
		t.Fatalf("select the native access-token synchronizer profile: %v", err)
	}
	if op.Record.Idempotency != "keyed" || op.Route.Method != http.MethodPost || op.Route.Path != "/v1/account/access-token" || op.Route.RatePolicy != "rate.provider" {
		t.Fatal("stored-session selection changed the canonical operation")
	}
	for _, policy := range []CSRFPolicy{
		{Mode: CSRFNone},
		{Mode: CSRFExactOrigin, RefererFallback: RefererFallbackDeny},
		{Mode: CSRFSessionState, TokenHeader: "X-Other-Token", RefererFallback: RefererFallbackDeny},
	} {
		c.CSRF = policy
		if _, err := NewCanonicalOperation(c); err == nil {
			t.Fatalf("accepted alternate access-token CSRF mode %v", policy.Mode)
		}
	}
}
