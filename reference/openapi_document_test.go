package reference

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	identityhttp "github.com/faustbrian/go-identity/http"
	ratelimit "github.com/faustbrian/go-rate-limit/v2"
	"github.com/faustbrian/go-rate-limit/v2/memory"
)

// openAPIDocumentShared is the deployment's shared rate.safe store: a real
// in-process memory store that counts every admission it is asked for.
type openAPIDocumentShared struct {
	*memory.Store
	calls atomic.Int32
}

func (*openAPIDocumentShared) Name() string { return "reference-openapi" }
func (s *openAPIDocumentShared) AdmitStrict(ctx context.Context, r ratelimit.Request) (ratelimit.Decision, error) {
	s.calls.Add(1)
	p := r.Policy
	r.Policy, _ = ratelimit.NewPolicy(ratelimit.PolicySpec{ID: p.ID(), Revision: p.Revision(), Algorithm: p.Algorithm(), Capacity: p.Capacity(), Period: p.Period(), Consistency: ratelimit.ConsistencyProcessLocal})
	return s.Store.AdmitStrict(ctx, r)
}

// The selected graph's operations as the catalog defines them: method and
// path per operation ID, read from the generated catalog the router admits.
func openAPICatalogRoutes(t *testing.T, ids ...string) map[string][2]string {
	t.Helper()
	raw, err := os.ReadFile("../http/catalog.json")
	if err != nil {
		t.Fatal(err)
	}
	var catalog struct {
		Operations []struct {
			ID     string  `json:"id"`
			Method *string `json:"http_method"`
			Path   *string `json:"http_path"`
		} `json:"operations"`
	}
	if err := json.Unmarshal(raw, &catalog); err != nil {
		t.Fatal(err)
	}
	routes := map[string][2]string{}
	for _, op := range catalog.Operations {
		if slices.Contains(ids, op.ID) && op.Method != nil && op.Path != nil {
			routes[op.ID] = [2]string{*op.Method, *op.Path}
		}
	}
	if len(routes) != len(ids) {
		t.Fatal("catalog lacks a selected operation", routes)
	}
	return routes
}

// identity.openapi.document through the Reference server: GET /openapi.json
// serves the exact immutable document, which describes exactly the selected
// graph's catalog operations, itself once, and nothing outside the graph; the
// direct export returns the same bytes; malformed requests are denied before
// the shared rate.safe debit, and exhaustion is 429.
func TestReferenceOpenAPIDocumentServesTheRegisteredManifest(t *testing.T) {
	c, d, f := serverFixture(t)
	unselected, err := NewServer(c, d, f)
	if err != nil {
		t.Fatal(err)
	}
	store, err := memory.New(memory.Options{MaxKeys: 1024, Shards: 4})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	shared := &openAPIDocumentShared{Store: store}
	rate, err := identityhttp.NewSafeRateLimiter(identityhttp.SafeRateConfig{Shared: shared, Namespace: "reference-openapi", MaximumDuration: time.Second, EmergencyMaximumKeys: 16,
		Now: time.Now, Degraded: func(context.Context, identityhttp.SafeRateEvent) error { return nil }})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { rate.Close() })
	c.HTTP.PublicMetadata = rate
	server, err := NewServer(c, d, f)
	if err != nil {
		t.Fatal(err)
	}
	request := func(mutate func(*http.Request)) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://health.example/openapi.json", nil)
		r.RequestURI = "/openapi.json"
		r.RemoteAddr = "127.0.0.1:1234"
		if mutate != nil {
			mutate(r)
		}
		w := httptest.NewRecorder()
		server.Handler().ServeHTTP(w, r)
		return w
	}

	// Without the selection the path is not served.
	r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://health.example/openapi.json", nil)
	r.RequestURI, r.RemoteAddr = "/openapi.json", "127.0.0.1:1234"
	w := httptest.NewRecorder()
	unselected.Handler().ServeHTTP(w, r)
	if w.Code != http.StatusNotFound {
		t.Fatal("unselected metadata served", w.Code)
	}

	served := request(nil)
	document := server.OpenAPI()
	if served.Code != http.StatusOK || !bytes.Equal(served.Body.Bytes(), document.JSON()) || served.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("served document is not the exact immutable snapshot", served.Code)
	}
	exported, err := document.OpenapiDocument(t.Context(), identityhttp.OpenapiDocumentRequest{})
	if err != nil || !bytes.Equal(exported.Document.JSON(), served.Body.Bytes()) || exported.Digest != sha256.Sum256(served.Body.Bytes()) {
		t.Fatal("direct export differs from the served document", err)
	}
	var wire struct {
		OpenAPI string `json:"openapi"`
		Paths   map[string]map[string]struct {
			OperationID string `json:"operationId"`
		} `json:"paths"`
	}
	if err := json.Unmarshal(served.Body.Bytes(), &wire); err != nil || wire.OpenAPI != "3.1.1" {
		t.Fatal("served document is not OpenAPI 3.1.1", wire.OpenAPI, err)
	}
	want := openAPICatalogRoutes(t, "identity.health", "identity.readiness", "identity.openapi.document")
	got := map[string][2]string{}
	for path, methods := range wire.Paths {
		for method, op := range methods {
			if _, dup := got[op.OperationID]; dup {
				t.Fatal("operation listed twice", op.OperationID)
			}
			got[op.OperationID] = [2]string{strings.ToUpper(method), path}
		}
	}
	if !maps.Equal(got, want) {
		t.Fatalf("document operations %v differ from the selected graph's catalog operations %v", got, want)
	}

	// Malformed requests are denied without debiting rate.safe.
	before := shared.calls.Load()
	for name, mutate := range map[string]func(*http.Request){
		"query":           func(r *http.Request) { r.URL.RawQuery, r.RequestURI = "x=1", "/openapi.json?x=1" },
		"authorization":   func(r *http.Request) { r.Header.Set("Authorization", "Bearer token") },
		"idempotency-key": func(r *http.Request) { r.Header.Set("Idempotency-Key", "key") },
	} {
		if w := request(mutate); w.Code != http.StatusBadRequest || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatal("malformed metadata request not denied", name, w.Code)
		}
	}
	if w := request(func(r *http.Request) { r.Host = "unknown.example" }); w.Code != http.StatusMisdirectedRequest {
		t.Fatal("unknown host not misdirected", w.Code)
	}
	if shared.calls.Load() != before {
		t.Fatal("a denied metadata request debited rate.safe")
	}
	// Exhausting rate.safe returns 429.
	for i := 0; ; i++ {
		w := request(nil)
		if w.Code == http.StatusTooManyRequests {
			break
		}
		if w.Code != http.StatusOK || i > 10000 {
			t.Fatal("metadata never exhausted rate.safe", w.Code)
		}
	}
}
