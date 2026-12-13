package identityhttp_test

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	identityhttp "github.com/faustbrian/go-identity/http"
)

func TestCanonicalAPIKeyDeleteExpiredRequiresStoredSynchronizer(t *testing.T) {
	const (
		owner = "identity/apikey"
		id    = "identity.apikey.delete-expired"
		path  = "/v1/apikey/delete-expired"
	)
	stored := identityhttp.CSRFPolicy{Mode: identityhttp.CSRFSessionState, TokenHeader: "X-CSRF-Token", RefererFallback: identityhttp.RefererFallbackDeny}
	config := identityhttp.CanonicalOperationConfig{
		Owner: owner, OperationID: id, CSRF: stored, MaximumSerializedBytes: 16384,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }),
	}
	t.Run("stored-session", func(t *testing.T) {
		op, err := identityhttp.NewCanonicalOperation(config)
		if err != nil {
			t.Fatal("original stored synchronizer rejected", err)
		}
		if op.Record.OperationID != id || op.Record.OpenAPIOperationID != id || op.Record.HandlerOwner != owner ||
			len(op.Record.Owners) != 1 || op.Record.Owners[0] != owner || op.Record.Access != "admin" ||
			op.Record.Authorization != (identityhttp.RouteAuthorization{Access: "admin", Policy: "administrative policy: admin"}) ||
			op.Record.CSRFOrigin != stored || op.Record.Idempotency != "keyed" || op.Record.RatePolicy != "rate.admin" ||
			op.Route != (identityhttp.Route{Method: http.MethodPost, Path: path, Authorization: op.Record.Authorization, CSRF: stored, RatePolicy: "rate.admin"}) {
			t.Fatal("selection changed canonical admin/keyed custody", op.Record, op.Route)
		}
		f, err := identityhttp.NewFeature(identityhttp.FeatureConfig{ID: owner, Operations: []identityhttp.OperationDescriptor{op}})
		if err != nil {
			t.Fatal(err)
		}
		handler, err := identityhttp.NewSelectedHandler(identityhttp.FeatureServices{Features: []identityhttp.Feature{f}})
		if err != nil {
			t.Fatal(err)
		}
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, httptest.NewRequest(http.MethodPost, path, nil))
		if response.Code != http.StatusNoContent {
			t.Fatal("selected expiry handler is unreachable", response.Code)
		}
		for _, idempotency := range []string{"repeat", "none"} {
			candidate := op
			candidate.Record.Idempotency = idempotency
			if _, err := identityhttp.NewFeature(identityhttp.FeatureConfig{ID: owner, Operations: []identityhttp.OperationDescriptor{candidate}}); !errors.Is(err, identityhttp.ErrInvalidInput) {
				t.Fatal("expiry admitted without original keyed custody", idempotency, err)
			}
		}
	})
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
}
