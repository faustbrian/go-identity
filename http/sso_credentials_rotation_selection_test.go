package identityhttp_test

import (
	"net/http"
	"testing"
	"time"

	identityhttp "github.com/faustbrian/go-identity/http"
)

func TestSSOCredentialRotationSelectsOriginalBrowserKey(t *testing.T) {
	c := identityhttp.CanonicalOperationConfig{
		Owner: "sso", OperationID: "identity.sso.provider.credentials-rotate",
		Handler: http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}), MaximumSerializedBytes: 4096,
		CSRF: identityhttp.CSRFPolicy{Mode: identityhttp.CSRFSessionState, TokenHeader: "X-CSRF-Token", RefererFallback: identityhttp.RefererFallbackDeny},
	}
	selected, err := identityhttp.NewCanonicalOperation(c)
	if err != nil || selected.Record.Idempotency != "keyed" || selected.Record.RatePolicy != "rate.admin" {
		t.Fatal("original browser key did not select the canonical privileged operation", err)
	}
	if _, err := identityhttp.NewFeature(identityhttp.FeatureConfig{ID: c.Owner, Operations: []identityhttp.OperationDescriptor{selected}}); err != nil {
		t.Fatal("feature selection rejected the exact native browser profile", err)
	}
	selected.Record.Idempotency = "rotate"
	if _, err := identityhttp.NewFeature(identityhttp.FeatureConfig{ID: c.Owner, Operations: []identityhttp.OperationDescriptor{selected}}); err == nil {
		t.Fatal("browser profile accepted without original keyed custody")
	}
	invalid := c
	invalid.CSRF.RefererFallback = identityhttp.RefererFallbackSameOriginHTTPS
	if _, err := identityhttp.NewCanonicalOperation(invalid); err == nil {
		t.Fatal("Referer fallback admitted")
	}
	invalid = c
	invalid.OperationID = "identity.sso.provider.update"
	if _, err := identityhttp.NewCanonicalOperation(invalid); err == nil {
		t.Fatal("provider update adopted credential rotation's stored-CSRF profile")
	}
	c.CSRF = identityhttp.CSRFPolicy{Mode: identityhttp.CSRFSessionOriginAndToken, TokenHeader: "X-CSRF-Token", TokenMaximumAge: time.Minute, RefererFallback: identityhttp.RefererFallbackDeny}
	legacy, err := identityhttp.NewCanonicalOperation(c)
	if err != nil || legacy.Record.Idempotency != "rotate" {
		t.Fatal("historical catalog operation changed", err)
	}
}
