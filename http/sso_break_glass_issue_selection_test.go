package identityhttp_test

import (
	"errors"
	"net/http"
	"testing"
	"time"

	identityhttp "github.com/faustbrian/go-identity/http"
)

func TestSSOBreakGlassIssueSelectsOriginalBrowserKey(t *testing.T) {
	const id = "identity.sso.break-glass.issue"
	stored := identityhttp.CSRFPolicy{Mode: identityhttp.CSRFSessionState, TokenHeader: "X-CSRF-Token", RefererFallback: identityhttp.RefererFallbackDeny}
	config := identityhttp.CanonicalOperationConfig{
		Owner: "sso", OperationID: id, CSRF: stored, MaximumSerializedBytes: 8192,
		Handler: http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}),
	}
	selected, err := identityhttp.NewCanonicalOperation(config)
	if err != nil {
		t.Fatal("original stored synchronizer was not selectable", err)
	}
	if selected.Record.OperationID != id || selected.Record.Idempotency != "keyed" || selected.Record.HandlerOwner != "sso" ||
		selected.Record.Access != "fresh organization owner plus `org:sso-break-glass`" || selected.Route.CSRF != stored ||
		selected.Route.Path != "/v1/sso/break-glass/issue" || selected.Route.Method != http.MethodPost || selected.Route.RatePolicy != "rate.admin" {
		t.Fatal("selected browser profile lost its exact authority, route, or rate policy")
	}
	if _, err := identityhttp.NewFeature(identityhttp.FeatureConfig{ID: "sso", Operations: []identityhttp.OperationDescriptor{selected}}); err != nil {
		t.Fatal("exact native browser profile rejected at feature selection", err)
	}
	selected.Record.Idempotency = "rotate"
	if _, err := identityhttp.NewFeature(identityhttp.FeatureConfig{ID: "sso", Operations: []identityhttp.OperationDescriptor{selected}}); !errors.Is(err, identityhttp.ErrInvalidInput) {
		t.Fatal("browser profile accepted without original keyed custody", err)
	}
	config.CSRF.RefererFallback = identityhttp.RefererFallbackSameOriginHTTPS
	if _, err := identityhttp.NewCanonicalOperation(config); !errors.Is(err, identityhttp.ErrInvalidInput) {
		t.Fatal("Referer fallback admitted", err)
	}
	config.CSRF = identityhttp.CSRFPolicy{
		Mode: identityhttp.CSRFSessionOriginAndToken, TokenHeader: "X-CSRF-Token",
		TokenMaximumAge: time.Minute, RefererFallback: identityhttp.RefererFallbackDeny,
	}
	legacy, err := identityhttp.NewCanonicalOperation(config)
	if err != nil || legacy.Record.Idempotency != "rotate" {
		t.Fatal("historical catalog profile changed", err)
	}
}
