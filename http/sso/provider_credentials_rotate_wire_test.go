package ssohttp

import (
	"encoding/json"
	"net/http/httptest"
	"testing"
	"time"

	identityhttp "github.com/faustbrian/go-identity/http"
)

func TestProviderCredentialsRotateSelectedCanonicalBrowserWire(t *testing.T) {
	c, owner, _, _, request, body := providerCredentialsRotateFixture(t)
	feature, err := NewProviderCredentialsRotateFeature(c)
	if err != nil {
		t.Fatal(err)
	}
	ops := feature.Operations()
	if len(ops) != 1 || ops[0].Record.Idempotency != "keyed" || ops[0].Record.RatePolicy != "rate.admin" || ops[0].Record.CSRFOrigin.Mode != identityhttp.CSRFSessionState {
		t.Fatal("incorrect selected browser policy")
	}
	operations, err := identityhttp.NewOperationDescriptors(identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
	if err != nil {
		t.Fatal(err)
	}
	h, document, err := identityhttp.NewRouter(identityhttp.TransportPolicy{Network: c.Network, HandlerTimeout: time.Second, Document: identityhttp.DocumentConfig{Title: "Identity", Version: "1"}}, operations, nil)
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, request(body))
	if w.Code != 200 || owner.calls != 1 {
		t.Fatalf("status=%d: %s", w.Code, w.Body.String())
	}
	var definition, doc map[string]any
	if json.Unmarshal(ops[0].Wire.Definition, &definition) != nil || json.Unmarshal(document.JSON(), &doc) != nil {
		t.Fatal("invalid selected OpenAPI")
	}
	parameters := definition["parameters"].([]any)
	if len(parameters) != 1 || parameters[0].(map[string]any)["name"] != "Idempotency-Key" || parameters[0].(map[string]any)["required"] != true {
		t.Fatal("missing original header contract")
	}
	schema := definition["requestBody"].(map[string]any)["content"].(map[string]any)["application/json"].(map[string]any)["schema"].(map[string]any)
	if schema["additionalProperties"] != false || len(schema["properties"].(map[string]any)) != 4 || len(doc["paths"].(map[string]any)) != 1 {
		t.Fatal("open or extra operation")
	}
	off, err := identityhttp.NewSelectedHandler(identityhttp.FeatureServices{})
	if err != nil {
		t.Fatal(err)
	}
	w = httptest.NewRecorder()
	off.ServeHTTP(w, request(body))
	if w.Code != 404 {
		t.Fatal("unselected route mounted")
	}
}
