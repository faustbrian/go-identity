package ssohttp

import (
	"encoding/json"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	identityhttp "github.com/faustbrian/go-identity/http"
)

func TestProviderEnableWireMatchesSelectedHTTPContract(t *testing.T) {
	c, _, _, request := providerEnableFixture(t)
	f, err := NewProviderEnableFeature(c)
	if err != nil {
		t.Fatal(err)
	}
	ops := f.Operations()
	if len(ops) != 1 || ops[0].Route.Path != providerEnablePath || ops[0].Record.Idempotency != "keyed" || ops[0].Record.RatePolicy != "rate.admin" {
		t.Fatal("incorrect canonical operation")
	}
	h, document := providerEnableRouter(t, c)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, request(providerEnableBody))
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	var definition, output, doc map[string]any
	if json.Unmarshal(ops[0].Wire.Definition, &definition) != nil || json.Unmarshal(w.Body.Bytes(), &output) != nil || json.Unmarshal(document.JSON(), &doc) != nil {
		t.Fatal("invalid wire or output")
	}
	body := definition["requestBody"].(map[string]any)["content"].(map[string]any)["application/json"].(map[string]any)["schema"].(map[string]any)
	if body["additionalProperties"] != false || !slices.Equal(body["required"].([]any), []any{"providerID", "expectedVersion", "domain"}) || len(body["properties"].(map[string]any)) != 3 {
		t.Fatal("request is not exact closed browser selector")
	}
	parameters := definition["parameters"].([]any)
	if len(parameters) != 1 || parameters[0].(map[string]any)["name"] != "Idempotency-Key" || parameters[0].(map[string]any)["required"] != true {
		t.Fatal("lost exact required key")
	}
	result := definition["responses"].(map[string]any)["200"].(map[string]any)["content"].(map[string]any)["application/json"].(map[string]any)["schema"].(map[string]any)
	if result["additionalProperties"] != false || len(result["properties"].(map[string]any)) != 4 || len(output) != 4 {
		t.Fatal("open or mismatched output")
	}
	for _, field := range result["required"].([]any) {
		if output[field.(string)] == nil {
			t.Fatal("missing documented output", field)
		}
	}
	completion := output["completion"].(map[string]any)
	if len(completion) != 2 || completion["outcome"] != "committed" {
		t.Fatal("unbounded native completion projection")
	}
	if len(doc["paths"].(map[string]any)) != 1 {
		t.Fatal("feature selected another operation")
	}

	offOps, err := identityhttp.NewOperationDescriptors(identityhttp.FeatureServices{})
	if err != nil {
		t.Fatal(err)
	}
	off, _, err := identityhttp.NewRouter(identityhttp.TransportPolicy{Network: c.Network, HandlerTimeout: time.Second, Document: identityhttp.DocumentConfig{Title: "Identity", Version: "1"}}, offOps, nil)
	if err != nil {
		t.Fatal(err)
	}
	w = httptest.NewRecorder()
	off.ServeHTTP(w, request(providerEnableBody))
	if w.Code != 404 {
		t.Fatal("unselected enable route available", w.Code)
	}
}
