package ssohttp

import (
	"encoding/json"
	"net/http/httptest"
	"slices"
	"testing"

	identityhttp "github.com/faustbrian/go-identity/http"
)

func TestProviderDeleteWireMatchesOnlySelectedPendingAdmission(t *testing.T) {
	c, _, _, request := providerDeleteFixture(t)
	f, err := NewProviderDeleteFeature(c)
	if err != nil {
		t.Fatal(err)
	}
	ops := f.Operations()
	if len(ops) != 1 || ops[0].Route.Path != providerDeletePath || ops[0].Record.Idempotency != "repeat" || ops[0].Record.RatePolicy != "rate.admin" {
		t.Fatal("incorrect canonical deletion operation")
	}
	h, document := providerDeleteRouter(t, c)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, request(providerDeleteBody))
	if w.Code != 200 {
		t.Fatal(w.Code)
	}
	var definition, doc, output map[string]any
	if json.Unmarshal(ops[0].Wire.Definition, &definition) != nil || json.Unmarshal(document.JSON(), &doc) != nil || json.Unmarshal(w.Body.Bytes(), &output) != nil {
		t.Fatal("invalid selected wire or response")
	}
	if _, exists := definition["parameters"]; exists {
		t.Fatal("repeat admission published key or command parameter")
	}
	body := definition["requestBody"].(map[string]any)["content"].(map[string]any)["application/json"].(map[string]any)["schema"].(map[string]any)
	if body["additionalProperties"] != false || len(body["properties"].(map[string]any)) != 2 || !slices.Equal(body["required"].([]any), []any{"providerID", "expectedVersion"}) {
		t.Fatal("request is not exact provider/version selector")
	}
	result := definition["responses"].(map[string]any)["200"].(map[string]any)["content"].(map[string]any)["application/json"].(map[string]any)["schema"].(map[string]any)
	if result["additionalProperties"] != false || len(result["properties"].(map[string]any)) != 1 || len(output) != 1 {
		t.Fatal("exposed fields outside safe cascade")
	}
	cascade := output["cascade"].(map[string]any)
	if len(cascade) != 4 || cascade["status"] != "deletion-pending" || cascade["generation"] != float64(1) || len(cascade["externalLimitations"].([]any)) != 0 || len(doc["paths"].(map[string]any)) != 1 {
		t.Fatal("pending projection or selected route changed")
	}
	off, err := identityhttp.NewSelectedHandler(identityhttp.FeatureServices{})
	if err != nil {
		t.Fatal(err)
	}
	w = httptest.NewRecorder()
	off.ServeHTTP(w, request(providerDeleteBody))
	if w.Code != 404 {
		t.Fatal("unselected deletion route mounted")
	}
}
