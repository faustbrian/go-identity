package identityhttp_test

import (
	"net/http"
	"net/http/httptest"
	"testing"

	identityhttp "github.com/faustbrian/go-identity/http"
)

func TestCanonicalOTPPasswordResetRecoveryRetainsOriginalReadPolicy(t *testing.T) {
	c := identityhttp.CanonicalOperationConfig{Owner: "identity/otp", OperationID: "identity.otp.password-reset.recover", Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }), CSRF: identityhttp.CSRFPolicy{Mode: identityhttp.CSRFExactOrigin, RefererFallback: identityhttp.RefererFallbackDeny}, MaximumSerializedBytes: 16384}
	op, err := identityhttp.NewCanonicalOperation(c)
	if err != nil {
		t.Fatal("native recovery contract unavailable", err)
	}
	if op.Record.Idempotency != "read" || op.Route.Method != "POST" || op.Route.Path != "/v1/otp/password-reset/recover" || op.Record.RatePolicy != "rate.verify" || op.Record.RequestSchema.ID != "identity.otp.password-reset.recover.request" {
		t.Fatal("recovery is not an original code-free read")
	}
	f, err := identityhttp.NewFeature(identityhttp.FeatureConfig{ID: "identity/otp", Operations: []identityhttp.OperationDescriptor{op}})
	if err != nil {
		t.Fatal(err)
	}
	h, err := identityhttp.NewSelectedHandler(identityhttp.FeatureServices{Features: []identityhttp.Feature{f}})
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequestWithContext(t.Context(), http.MethodPost, op.Route.Path, nil))
	if w.Code != http.StatusNoContent {
		t.Fatal("exact selected dispatch unavailable", w.Code)
	}
	for _, policy := range []identityhttp.CSRFPolicy{{Mode: identityhttp.CSRFNone}, {Mode: identityhttp.CSRFExactOrigin, RefererFallback: identityhttp.RefererFallbackSameOriginHTTPS}, {Mode: identityhttp.CSRFSessionState, TokenHeader: "X-CSRF-Token", RefererFallback: identityhttp.RefererFallbackDeny}} {
		c.CSRF = policy
		if _, err := identityhttp.NewCanonicalOperation(c); err == nil {
			t.Fatal("recovery accepted different custody/CSRF policy")
		}
	}
	c.Owner = "identity/password"
	c.CSRF = identityhttp.CSRFPolicy{Mode: identityhttp.CSRFExactOrigin, RefererFallback: identityhttp.RefererFallbackDeny}
	if _, err := identityhttp.NewCanonicalOperation(c); err == nil {
		t.Fatal("secondary owner became transport authority")
	}
}
