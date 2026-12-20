package identityhttp_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	identityhttp "github.com/faustbrian/go-identity/http"
)

func TestRouterPublicMetadataSharesSelectedSnapshot(t *testing.T) {
	rate, _, _ := safeLimiter(t)
	policy := routerPolicy()
	policy.PublicMetadata = rate
	probes, err := identityhttp.NewProbeFeature(identityhttp.ProbeConfig{
		State: func() identityhttp.ServerState { return identityhttp.ServerRunning }, Timeout: time.Second,
		Readiness: identityhttp.ReadinessProvider{Check: func(_ context.Context) (identityhttp.ReadinessSnapshot, error) {
			return identityhttp.ReadinessSnapshot{Ready: true}, nil
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	operations, err := identityhttp.NewOperationDescriptors(identityhttp.FeatureServices{Features: []identityhttp.Feature{probes}})
	if err != nil {
		t.Fatal(err)
	}
	handler, document, err := identityhttp.NewRouter(policy, operations, nil)
	if err != nil {
		t.Fatal(err)
	}
	var exported struct {
		Paths map[string]map[string]struct {
			OperationID string                     `json:"operationId"`
			Responses   map[string]json.RawMessage `json:"responses"`
		} `json:"paths"`
	}
	if err := json.Unmarshal(document.JSON(), &exported); err != nil {
		t.Fatal(err)
	}
	for path, id := range map[string]string{
		"/healthz": "identity.health", "/readyz": "identity.readiness", "/openapi.json": "identity.openapi.document",
	} {
		if exported.Paths[path]["get"].OperationID != id {
			t.Fatalf("missing selected operation %s at %s", id, path)
		}
	}
	if len(document.Operations()) != 3 || len(operations) != 2 {
		t.Fatal("metadata must extend the owned snapshot without changing caller operations")
	}
	if denial := exported.Paths["/openapi.json"]["get"].Responses["403"]; !bytes.Contains(denial, []byte("https_required")) {
		t.Fatal("metadata wire omits the router's HTTPS-required denial")
	}
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, metadataRequest())
	if w.Code != http.StatusOK || !bytes.Equal(w.Body.Bytes(), document.JSON()) ||
		w.Header().Get("Referrer-Policy") != "no-referrer" || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("metadata did not use the protected exact snapshot: status %d", w.Code)
	}
	for _, path := range []string{"/healthz", "/readyz"} {
		r := metadataRequest()
		r.URL.Path, r.RequestURI = path, path
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Code != http.StatusOK {
			t.Fatalf("metadata selection removed %s: %d", path, w.Code)
		}
	}
}

func TestRouterPublicMetadataDeniesBeforeSharedRateDebit(t *testing.T) {
	rate, _, _ := safeLimiter(t)
	policy := routerPolicy()
	policy.PublicMetadata = rate
	handler, document, err := identityhttp.NewRouter(policy, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		change func(*http.Request)
		status int
	}{
		{"unknown host", func(r *http.Request) { r.Host = "private.invalid" }, 421},
		{"plain HTTP", func(r *http.Request) { r.TLS = nil; r.URL.Scheme = "http" }, 403},
		{"credential", func(r *http.Request) { r.Header.Set("Authorization", "Bearer private") }, 400},
		{"query", func(r *http.Request) { r.URL.RawQuery = "private=value"; r.RequestURI += "?private=value" }, 400},
		{"body", func(r *http.Request) { r.ContentLength = 1 }, 400},
		{"method", func(r *http.Request) { r.Method = http.MethodHead }, 405},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := metadataRequest()
			tc.change(r)
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, r)
			if w.Code != tc.status || bytes.Contains(w.Body.Bytes(), []byte("private")) || w.Header().Get("Referrer-Policy") != "no-referrer" {
				t.Fatalf("unsafe metadata denial: %d", w.Code)
			}
		})
	}
	for range 100 {
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, metadataRequest())
		if w.Code != http.StatusOK || !bytes.Equal(w.Body.Bytes(), document.JSON()) {
			t.Fatalf("invalid metadata requests consumed shared budget: %d", w.Code)
		}
	}
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, metadataRequest())
	if w.Code != http.StatusTooManyRequests || w.Header().Get("Retry-After") == "" {
		t.Fatalf("metadata bypassed its shared budget: %d", w.Code)
	}
	rate.Close()
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, metadataRequest())
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("closed metadata rate owner did not fail closed: %d", w.Code)
	}
}

func TestRouterPublicMetadataConstructionIsAtomic(t *testing.T) {
	for _, tc := range []string{"unconfigured limiter", "route collision", "operation collision"} {
		t.Run(tc, func(t *testing.T) {
			rate, _, _ := safeLimiter(t)
			policy := routerPolicy()
			policy.PublicMetadata = rate
			var ops []identityhttp.OperationDescriptor
			switch tc {
			case "unconfigured limiter":
				policy.PublicMetadata = new(identityhttp.SafeRateLimiter)
			case "route collision":
				op := extensionDescriptor(t, "metadata", "collision")
				op.Record.Path, op.Route.Path = "/openapi.json", "/openapi.json"
				ops = append(ops, op)
			case "operation collision":
				op, err := identityhttp.NewCanonicalOperation(identityhttp.CanonicalOperationConfig{
					Owner: "identity/http", OperationID: "identity.openapi.document", Handler: http.NotFoundHandler(),
					CSRF: identityhttp.CSRFPolicy{Mode: identityhttp.CSRFNone}, MaximumSerializedBytes: 16384,
				})
				if err != nil {
					t.Fatal(err)
				}
				ops = append(ops, op)
			}
			h, doc, err := identityhttp.NewRouter(policy, ops, nil)
			if err == nil || h != nil || len(doc.JSON()) != 0 {
				t.Fatal("invalid public metadata returned partial handler/document")
			}
		})
	}
}
