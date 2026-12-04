package identityhttp_test

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	identityhttp "github.com/faustbrian/go-identity/http"
)

func TestCanonicalAuditRetentionPolicyUpdateRequiresStoredSynchronizer(t *testing.T) {
	const (
		owner = "identity/reference"
		id    = "identity.audit-retention.policy.update"
		path  = "/v1/audit-retention/policy/update"
	)
	stored := identityhttp.CSRFPolicy{Mode: identityhttp.CSRFSessionState, TokenHeader: "X-CSRF-Token", RefererFallback: identityhttp.RefererFallbackDeny}
	config := identityhttp.CanonicalOperationConfig{
		Owner: owner, OperationID: id, CSRF: stored, MaximumSerializedBytes: 16384,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }),
	}
	op, err := identityhttp.NewCanonicalOperation(config)
	if err != nil {
		t.Fatal("original stored synchronizer rejected", err)
	}
	feature, err := identityhttp.NewFeature(identityhttp.FeatureConfig{ID: owner, Operations: []identityhttp.OperationDescriptor{op}})
	if err != nil {
		t.Fatal(err)
	}
	services := identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}}
	selected, err := identityhttp.NewOperationDescriptors(services)
	if err != nil || len(selected) != 1 {
		t.Fatal("operation not selected", err)
	}
	got := selected[0]
	if got.Record.OperationID != id || got.Record.HandlerOwner != owner || got.Route.Method != http.MethodPost || got.Route.Path != path ||
		got.Route.CSRF != stored || got.Record.CSRFOrigin != stored || got.Record.Idempotency != "keyed" || got.Record.RatePolicy != "rate.admin" {
		t.Fatal("selection changed canonical custody", got.Record)
	}
	for _, check := range []struct {
		name     string
		services identityhttp.FeatureServices
		status   int
	}{
		{"disabled", identityhttp.FeatureServices{}, http.StatusNotFound},
		{"selected", services, http.StatusNoContent},
	} {
		t.Run(check.name, func(t *testing.T) {
			handler, err := identityhttp.NewSelectedHandler(check.services)
			if err != nil {
				t.Fatal(err)
			}
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, httptest.NewRequest(http.MethodPost, path, nil))
			if response.Code != check.status {
				t.Fatalf("status = %d, want %d", response.Code, check.status)
			}
		})
	}
	for _, check := range []struct {
		name string
		csrf identityhttp.CSRFPolicy
	}{
		{"generic-aged", identityhttp.CSRFPolicy{Mode: identityhttp.CSRFSessionOriginAndToken, TokenHeader: "X-CSRF-Token", TokenMaximumAge: time.Minute, RefererFallback: identityhttp.RefererFallbackDeny}},
		{"origin-only", identityhttp.CSRFPolicy{Mode: identityhttp.CSRFExactOrigin, RefererFallback: identityhttp.RefererFallbackDeny}},
		{"unprotected", identityhttp.CSRFPolicy{Mode: identityhttp.CSRFNone}},
		{"alternate-header", identityhttp.CSRFPolicy{Mode: identityhttp.CSRFSessionState, TokenHeader: "Other-Token", RefererFallback: identityhttp.RefererFallbackDeny}},
		{"stored-with-age", identityhttp.CSRFPolicy{Mode: identityhttp.CSRFSessionState, TokenHeader: "X-CSRF-Token", TokenMaximumAge: time.Minute, RefererFallback: identityhttp.RefererFallbackDeny}},
		{"referer-fallback", identityhttp.CSRFPolicy{Mode: identityhttp.CSRFSessionState, TokenHeader: "X-CSRF-Token", RefererFallback: identityhttp.RefererFallbackSameOriginHTTPS}},
	} {
		t.Run(check.name, func(t *testing.T) {
			candidate := config
			candidate.CSRF = check.csrf
			if _, err := identityhttp.NewCanonicalOperation(candidate); !errors.Is(err, identityhttp.ErrInvalidInput) {
				t.Fatal("incompatible synchronizer admitted", err)
			}
		})
	}
	config.Owner = "identity/session"
	if _, err := identityhttp.NewCanonicalOperation(config); !errors.Is(err, identityhttp.ErrInvalidInput) {
		t.Fatal("wrong transport owner admitted", err)
	}
}
