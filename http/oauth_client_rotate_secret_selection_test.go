package identityhttp_test

import (
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"
	"time"

	identityhttp "github.com/faustbrian/go-identity/http"
)

func TestOAuthClientRotateSecretSelectsStoredSynchronizerAndOriginalKey(t *testing.T) {
	const operation = "identity.oauth-server.client-rotate-secret"
	stored := identityhttp.CSRFPolicy{Mode: identityhttp.CSRFSessionState, TokenHeader: "X-CSRF-Token", RefererFallback: identityhttp.RefererFallbackDeny}
	legacyPolicy := identityhttp.CSRFPolicy{Mode: identityhttp.CSRFSessionOriginAndToken, TokenHeader: "X-CSRF-Token", TokenMaximumAge: time.Minute, RefererFallback: identityhttp.RefererFallbackDeny}
	handler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("X-Selected-Operation", operation)
		w.WriteHeader(http.StatusAccepted)
	})
	config := identityhttp.CanonicalOperationConfig{Owner: "oauth-server", OperationID: operation, Handler: handler, CSRF: legacyPolicy, MaximumSerializedBytes: 4096}
	legacy, err := identityhttp.NewCanonicalOperation(config)
	if err != nil || legacy.Record.Idempotency != "rotate" {
		t.Fatal("historical rotation descriptor changed", err)
	}
	config.CSRF = stored
	selected, err := identityhttp.NewCanonicalOperation(config)
	if err != nil {
		t.Fatal("select stored-session keyed client rotation", err)
	}
	feature, err := identityhttp.NewFeature(identityhttp.FeatureConfig{ID: "oauth-server", Operations: []identityhttp.OperationDescriptor{selected}})
	if err != nil {
		t.Fatal("configure selected client rotation", err)
	}
	ops, err := identityhttp.NewOperationDescriptors(identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
	if err != nil || len(ops) != 1 {
		t.Fatal("compose selected client rotation", err)
	}
	got := ops[0]
	if got.Record.Idempotency != "keyed" || got.Record.CSRFOrigin != stored || got.Route.CSRF != stored || got.Route.RatePolicy != "rate.secret" {
		t.Fatal("rotation lost keyed stored-session custody or shared secret policy")
	}
	got.Record.Idempotency = legacy.Record.Idempotency
	got.Record.CSRFOrigin = legacy.Record.CSRFOrigin
	got.Route.CSRF = legacy.Route.CSRF
	if !reflect.DeepEqual(got.Record, legacy.Record) || got.Route != legacy.Route ||
		!reflect.DeepEqual(got.Schemas, legacy.Schemas) || !reflect.DeepEqual(got.Wire, legacy.Wire) ||
		!reflect.DeepEqual(got.ProviderPathIDs, legacy.ProviderPathIDs) {
		t.Fatal("selected rotation changed unrelated descriptor metadata")
	}
	selectedHandler, err := identityhttp.NewSelectedHandler(identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
	if err != nil {
		t.Fatal("compose selected rotation handler", err)
	}
	response := httptest.NewRecorder()
	selectedHandler.ServeHTTP(response, httptest.NewRequestWithContext(t.Context(), selected.Route.Method, selected.Route.Path, nil))
	if response.Code != http.StatusAccepted || response.Header().Get("X-Selected-Operation") != operation {
		t.Fatal("selected rotation did not retain its feature-owned handler")
	}
	for _, profile := range []struct {
		name        string
		op          identityhttp.OperationDescriptor
		idempotency string
	}{
		{"stored-rotate", selected, "rotate"},
		{"stored-once", selected, "once"},
		{"default-keyed", legacy, "keyed"},
	} {
		t.Run(profile.name, func(t *testing.T) {
			profile.op.Record.Idempotency = profile.idempotency
			if _, err := identityhttp.NewFeature(identityhttp.FeatureConfig{ID: "oauth-server", Operations: []identityhttp.OperationDescriptor{profile.op}}); err == nil {
				t.Fatal("rotation admitted mismatched key custody")
			}
		})
	}
	for _, invalid := range []identityhttp.CSRFPolicy{
		{Mode: identityhttp.CSRFNone},
		{Mode: identityhttp.CSRFExactOrigin, RefererFallback: identityhttp.RefererFallbackDeny},
		{Mode: identityhttp.CSRFSessionState, RefererFallback: identityhttp.RefererFallbackDeny},
		{Mode: identityhttp.CSRFSessionState, TokenHeader: "X-Other-Token", RefererFallback: identityhttp.RefererFallbackDeny},
		{Mode: identityhttp.CSRFSessionState, TokenHeader: "X-CSRF-Token", TokenMaximumAge: time.Minute, RefererFallback: identityhttp.RefererFallbackDeny},
		{Mode: identityhttp.CSRFSessionState, TokenHeader: "X-CSRF-Token", RefererFallback: identityhttp.RefererFallbackSameOriginHTTPS},
	} {
		config.CSRF = invalid
		if _, err := identityhttp.NewCanonicalOperation(config); err == nil {
			t.Fatalf("rotation admitted a different stored-session policy: %+v", invalid)
		}
	}
}
