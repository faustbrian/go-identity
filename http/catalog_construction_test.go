package identityhttp_test

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"
	"time"

	identityhttp "github.com/faustbrian/go-identity/http"
)

func catalogConstructionConfig(tb testing.TB) identityhttp.CanonicalOperationConfig {
	tb.Helper()
	live, _, err := identityhttp.NewProbeHandlers(identityhttp.ProbeConfig{
		State:   func() identityhttp.ServerState { return identityhttp.ServerRunning },
		Timeout: time.Second,
		Readiness: identityhttp.ReadinessProvider{Check: func(context.Context) (identityhttp.ReadinessSnapshot, error) {
			return identityhttp.ReadinessSnapshot{Ready: true}, nil
		}},
	})
	if err != nil {
		tb.Fatal(err)
	}
	return identityhttp.CanonicalOperationConfig{
		Owner: "identity/http", OperationID: "identity.health", Handler: live,
		CSRF: identityhttp.CSRFPolicy{Mode: identityhttp.CSRFNone}, MaximumSerializedBytes: 16384,
	}
}

func TestCanonicalOperationConstructionAllocationBudget(t *testing.T) {
	config := catalogConstructionConfig(t)
	allocations := testing.AllocsPerRun(10, func() {
		if _, err := identityhttp.NewCanonicalOperation(config); err != nil {
			t.Fatal(err)
		}
	})
	// One detached descriptor needs only its own metadata. This generous budget
	// permits constructor changes but rejects decoding all catalog rows per call
	// (over 4,500 allocations on the pre-cache implementation).
	if allocations > 256 {
		t.Fatalf("repeated single-operation construction allocated %.0f times; budget 256", allocations)
	}
}

func TestCanonicalAccountEnrollmentRequiresStoredSessionCSRF(t *testing.T) {
	policy := identityhttp.CSRFPolicy{Mode: identityhttp.CSRFSessionState, TokenHeader: "X-CSRF-Token", RefererFallback: identityhttp.RefererFallbackDeny}
	config := identityhttp.CanonicalOperationConfig{
		Owner: "identity/session", OperationID: "identity.session.container-enroll",
		Handler: http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}), CSRF: policy, MaximumSerializedBytes: 4096,
	}
	op, err := identityhttp.NewCanonicalOperation(config)
	if err != nil || op.Route.Method != http.MethodPost || op.Route.Path != "/v1/session/container/enroll" || op.Route.CSRF != policy ||
		op.Record.Idempotency != "keyed" || op.Record.RatePolicy != "rate.secret" {
		t.Fatal("enrollment is missing its exact keyed and stored-CSRF route", err)
	}
	for _, weaker := range []identityhttp.CSRFPolicy{{Mode: identityhttp.CSRFNone}, {Mode: identityhttp.CSRFExactOrigin, RefererFallback: identityhttp.RefererFallbackDeny}} {
		config.CSRF = weaker
		if _, err := identityhttp.NewCanonicalOperation(config); err == nil {
			t.Fatal("enrollment accepted a policy without the original synchronizer")
		}
	}
}

func TestCanonicalAccountRebindRequiresStoredSessionCSRF(t *testing.T) {
	policy := identityhttp.CSRFPolicy{Mode: identityhttp.CSRFSessionState, TokenHeader: "X-CSRF-Token", RefererFallback: identityhttp.RefererFallbackDeny}
	config := identityhttp.CanonicalOperationConfig{
		Owner: "identity/session", OperationID: "identity.session.container-rebind",
		Handler: http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}), CSRF: policy, MaximumSerializedBytes: 4096,
	}
	op, err := identityhttp.NewCanonicalOperation(config)
	if err != nil || op.Route.Method != http.MethodPost || op.Route.Path != "/v1/session/container/rebind" || op.Route.CSRF != policy ||
		op.Record.Idempotency != "repeat" || op.Record.RatePolicy != "rate.secret" {
		t.Fatal("rebind did not require the exact unkeyed stored-CSRF route", err)
	}
	config.CSRF = identityhttp.CSRFPolicy{Mode: identityhttp.CSRFExactOrigin, RefererFallback: identityhttp.RefererFallbackDeny}
	if _, err := identityhttp.NewCanonicalOperation(config); err == nil {
		t.Fatal("rebind accepted origin without the original synchronizer")
	}
}

func TestCanonicalDurableLastLoginMethodRequiresExactPolicy(t *testing.T) {
	stored := identityhttp.CSRFPolicy{Mode: identityhttp.CSRFSessionState, TokenHeader: "X-CSRF-Token", RefererFallback: identityhttp.RefererFallbackDeny}
	aged := identityhttp.CSRFPolicy{Mode: identityhttp.CSRFSessionOriginAndToken, TokenHeader: "X-CSRF-Token", TokenMaximumAge: time.Minute, RefererFallback: identityhttp.RefererFallbackDeny}
	none := identityhttp.CSRFPolicy{Mode: identityhttp.CSRFNone}
	handler := http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})
	var descriptors []identityhttp.OperationDescriptor
	for _, action := range []string{"opt-in", "clear", "withdraw"} {
		t.Run(action, func(t *testing.T) {
			config := identityhttp.CanonicalOperationConfig{
				Owner: "identity/session", OperationID: "identity.session.last-method-durable-" + action,
				Handler: handler, CSRF: stored, MaximumSerializedBytes: 4096,
			}
			op, err := identityhttp.NewCanonicalOperation(config)
			if err != nil || op.Route.Method != http.MethodPost || op.Route.Path != "/v1/session/last-method-durable-"+action || op.Route.CSRF != stored ||
				op.Record.Idempotency != "keyed" || op.Record.RatePolicy != "rate.safe" {
				t.Errorf("durable mutation did not require exact keyed and stored-CSRF policy: %v", err)
			} else {
				descriptors = append(descriptors, op)
			}
			for _, wrong := range []identityhttp.CSRFPolicy{
				none, aged,
				{Mode: identityhttp.CSRFExactOrigin, RefererFallback: identityhttp.RefererFallbackDeny},
				{Mode: identityhttp.CSRFSessionState, TokenHeader: "X-Other-Token", RefererFallback: identityhttp.RefererFallbackDeny},
			} {
				config.CSRF = wrong
				if _, err := identityhttp.NewCanonicalOperation(config); err == nil {
					t.Errorf("durable mutation accepted different CSRF policy: %+v", wrong)
				}
			}
		})
	}
	config := identityhttp.CanonicalOperationConfig{
		Owner: "identity/session", OperationID: "identity.session.last-method-durable-read",
		Handler: handler, CSRF: none, MaximumSerializedBytes: 4096,
	}
	op, err := identityhttp.NewCanonicalOperation(config)
	if err != nil || op.Route.Method != http.MethodGet || op.Route.Path != "/v1/session/last-method-durable-read" || op.Route.CSRF != none ||
		op.Record.Idempotency != "read" || op.Record.RatePolicy != "rate.safe" {
		t.Fatal("durable read did not select the exact authenticated read policy", err)
	}
	config.CSRF = stored
	if _, err := identityhttp.NewCanonicalOperation(config); err == nil {
		t.Fatal("durable read accepted stored-session CSRF policy")
	}
	if _, err := identityhttp.NewFeature(identityhttp.FeatureConfig{ID: config.Owner, Operations: append(descriptors, op)}); err != nil {
		t.Fatal("durable read and all three mutations cannot be selected together", err)
	}
	unselected, err := identityhttp.NewSelectedHandler(identityhttp.FeatureServices{})
	if err != nil {
		t.Fatal(err)
	}
	response := httptest.NewRecorder()
	unselected.ServeHTTP(response, httptest.NewRequest(http.MethodGet, op.Route.Path, nil))
	if response.Code != http.StatusNotFound {
		t.Fatalf("unselected durable read exposed a route: %d", response.Code)
	}
}

func TestCanonicalOAuthProxyCallbackSelectsOnlyExactProviderGET(t *testing.T) {
	const endpoint = "/oauth2/callback/proxy"
	const owner = "identity/oauth/proxy"
	op, err := identityhttp.NewCanonicalOperation(identityhttp.CanonicalOperationConfig{
		Owner: owner, OperationID: "identity.oauth.proxy-forward",
		Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }),
		CSRF:    identityhttp.CSRFPolicy{Mode: identityhttp.CSRFExactOrigin, RefererFallback: identityhttp.RefererFallbackDeny}, MaximumSerializedBytes: 16384,
	})
	if err != nil {
		t.Fatal(err)
	}
	if op.Route.Method != http.MethodGet || op.Route.Path != endpoint || op.Record.Idempotency != "once" || op.Record.RatePolicy != "rate.provider-callback" {
		t.Fatalf("canonical proxy callback route: %s %s (%s, %s)", op.Route.Method, op.Route.Path, op.Record.Idempotency, op.Record.RatePolicy)
	}
	op.Wire = &identityhttp.WireOperation{Definition: []byte(`{"operationId":"identity.oauth.proxy-forward","responses":{"303":{"description":"Forward to the registered preview"}}}`)}
	feature, err := identityhttp.NewFeature(identityhttp.FeatureConfig{ID: owner, Operations: []identityhttp.OperationDescriptor{op}})
	if err != nil {
		t.Fatal(err)
	}
	selected, _, err := identityhttp.NewDocumentedHandler(t.Context(), identityhttp.DocumentConfig{Title: "Preview", Version: "1"}, identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		method, path string
		status       int
	}{
		{http.MethodGet, endpoint, http.StatusNoContent},
		{http.MethodPost, endpoint, http.StatusMethodNotAllowed},
		{http.MethodHead, endpoint, http.StatusMethodNotAllowed},
		{http.MethodGet, endpoint + "/", http.StatusNotFound},
	} {
		r := httptest.NewRequest(tc.method, tc.path, nil)
		w := httptest.NewRecorder()
		selected.ServeHTTP(w, r)
		if w.Code != tc.status || (tc.status == http.StatusMethodNotAllowed && w.Header().Get("Allow") != "GET") {
			t.Fatalf("%s %s returned %d, want %d", tc.method, tc.path, w.Code, tc.status)
		}
	}
}

func TestCanonicalOperationConstructionMetadataIsolation(t *testing.T) {
	config := catalogConstructionConfig(t)
	want, err := identityhttp.NewCanonicalOperation(config)
	if err != nil {
		t.Fatal(err)
	}
	op, err := identityhttp.NewCanonicalOperation(config)
	if err != nil {
		t.Fatal(err)
	}
	feature, err := identityhttp.NewFeature(identityhttp.FeatureConfig{ID: config.Owner, Operations: []identityhttp.OperationDescriptor{op}})
	if err != nil {
		t.Fatal(err)
	}
	mutateCatalogDescriptor(&op)
	exported := feature.Operations()
	assertCatalogDescriptor(t, exported[0], want)
	mutateCatalogDescriptor(&exported[0])
	selected, err := identityhttp.NewOperationDescriptors(identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
	if err != nil || len(selected) != 1 {
		t.Fatalf("selection after exported mutation: %v", err)
	}
	assertCatalogDescriptor(t, selected[0], want)
	mutateCatalogDescriptor(&selected[0])
	fresh, err := identityhttp.NewCanonicalOperation(config)
	if err != nil {
		t.Fatal(err)
	}
	assertCatalogDescriptor(t, fresh, want)
	w := httptest.NewRecorder()
	fresh.Handler.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if w.Code != http.StatusOK || w.Body.String() != "{\"status\":\"alive\"}\n" {
		t.Fatal("exported metadata mutation changed the owned probe")
	}
}

func TestCanonicalOperationConstructionConcurrent(t *testing.T) {
	config := catalogConstructionConfig(t)
	for worker := 0; worker < 8; worker++ {
		t.Run(fmt.Sprint(worker), func(t *testing.T) {
			t.Parallel()
			for range 16 {
				op, err := identityhttp.NewCanonicalOperation(config)
				if err != nil {
					t.Fatal(err)
				}
				if op.Record.OperationID != config.OperationID || len(op.Record.Owners) != 1 || op.Record.Owners[0] != config.Owner || op.Route.Path != "/healthz" || len(op.Schemas) != 3 {
					t.Fatal("concurrent construction observed changed canonical metadata")
				}
				mutateCatalogDescriptor(&op)
			}
		})
	}
}

func mutateCatalogDescriptor(op *identityhttp.OperationDescriptor) {
	op.Record.Owners[0] = "untrusted"
	op.Record.RequestSchema.Digest[0] ^= 0xff
	op.Record.CSRFOrigin.Mode = identityhttp.CSRFExactOrigin
	op.Route.Path = "/untrusted"
	op.Schemas[0].Name = "Untrusted"
	op.Schemas[0].Schema.Digest[0] ^= 0xff
}

func assertCatalogDescriptor(t *testing.T, got, want identityhttp.OperationDescriptor) {
	t.Helper()
	if !reflect.DeepEqual(got.Record, want.Record) || got.Route != want.Route || !reflect.DeepEqual(got.Schemas, want.Schemas) || got.Handler != want.Handler {
		t.Fatal("caller mutation escaped a detached canonical descriptor")
	}
}

func BenchmarkCanonicalOperationConstruction(b *testing.B) {
	config := catalogConstructionConfig(b)
	if _, err := identityhttp.NewCanonicalOperation(config); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		op, err := identityhttp.NewCanonicalOperation(config)
		if err != nil || op.Route.Method != http.MethodGet || op.Route.Path != "/healthz" {
			b.Fatalf("canonical health construction: %v", err)
		}
	}
}
