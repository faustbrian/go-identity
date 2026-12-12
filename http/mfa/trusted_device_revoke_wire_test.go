package mfahttp

import (
	"encoding/json"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	identityhttp "github.com/faustbrian/go-identity/http"
)

func TestTrustedDeviceRevokeWireAgreesWithNativeHTTP(t *testing.T) {
	c, _, _, _, request := trustedDeviceRevokeFixture(t)
	h, err := NewTrustedDeviceRevokeHandler(c)
	if err != nil {
		t.Fatal(err)
	}
	op, err := identityhttp.NewCanonicalOperation(identityhttp.CanonicalOperationConfig{Owner: "identity/mfa", OperationID: "identity.mfa.trusted-device-revoke", Handler: h, CSRF: identityhttp.CSRFPolicy{Mode: identityhttp.CSRFSessionState, TokenHeader: "X-CSRF-Token", RefererFallback: identityhttp.RefererFallbackDeny}, MaximumSerializedBytes: 4096})
	if err != nil {
		t.Fatal(err)
	}
	op.Wire = trustedDeviceRevokeWire(c)
	if op.Record.Idempotency != "repeat" || op.Route.Path != request.URL.Path || op.Record.RatePolicy != "rate.secret" {
		t.Fatal("transport changed canonical operation semantics")
	}
	feature, err := identityhttp.NewFeature(identityhttp.FeatureConfig{ID: "identity/mfa", Operations: []identityhttp.OperationDescriptor{op}})
	if err != nil {
		t.Fatal(err)
	}
	ops, err := identityhttp.NewOperationDescriptors(identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
	if err != nil {
		t.Fatal(err)
	}
	router, _, err := identityhttp.NewRouter(identityhttp.TransportPolicy{Network: c.Network, HandlerTimeout: time.Second, Document: identityhttp.DocumentConfig{Title: "Revocation", Version: "1"}}, ops, nil)
	if err != nil {
		t.Fatal("wire is not valid router/OpenAPI input", err)
	}
	w := httptest.NewRecorder()
	router.ServeHTTP(w, request)
	if w.Code != 200 {
		t.Fatal("documented route did not execute native boundary", w.Code)
	}
	var definition, output map[string]any
	if json.Unmarshal(op.Wire.Definition, &definition) != nil || json.Unmarshal(w.Body.Bytes(), &output) != nil {
		t.Fatal("invalid wire or response JSON")
	}
	if definition["operationId"] != "identity.mfa.trusted-device-revoke" {
		t.Fatal("wrong OpenAPI operation")
	}
	body := definition["requestBody"].(map[string]any)["content"].(map[string]any)["application/json"].(map[string]any)["schema"].(map[string]any)
	props := body["properties"].(map[string]any)
	if body["additionalProperties"] != false || len(props) != 3 || props["deviceID"] == nil || !slices.Equal(body["required"].([]any), []any{"commandID", "proofID"}) {
		t.Fatal("wire admits overrides or loses omission-only all selection")
	}
	for _, p := range definition["parameters"].([]any) {
		if p.(map[string]any)["name"] == "Idempotency-Key" || p.(map[string]any)["name"] == "Authorization" {
			t.Fatal("wire advertised forbidden header")
		}
	}
	success := definition["responses"].(map[string]any)["200"].(map[string]any)["content"].(map[string]any)["application/json"].(map[string]any)["schema"].(map[string]any)["oneOf"].([]any)[0].(map[string]any)
	for name := range output {
		if success["properties"].(map[string]any)[name] == nil {
			t.Fatal("HTTP emits an undocumented field", name)
		}
	}
	for _, name := range success["required"].([]any) {
		if output[name.(string)] == nil {
			t.Fatal("HTTP omitted a required field", name)
		}
	}
	propagation := output["revocation"].(map[string]any)["propagation"].(map[string]any)
	if propagation["status"] != "completed" || propagation["authorityVersion"] != float64(7) {
		t.Fatal("wire did not retain typed native propagation")
	}
}
