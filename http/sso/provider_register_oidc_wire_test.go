package ssohttp

import (
	"encoding/json"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
)

func TestProviderRegisterOIDCWireMatchesClosedStaticHTTP(t *testing.T) {
	c, _, _, request := providerRegisterOIDCFixture(t)
	f, err := NewProviderRegisterOIDCFeature(c)
	if err != nil {
		t.Fatal(err)
	}
	ops := f.Operations()
	if len(ops) != 1 || ops[0].Route.Path != providerRegisterOIDCPath || ops[0].Record.Idempotency != "keyed" || ops[0].Record.RatePolicy != "rate.admin" {
		t.Fatal("wrong canonical operation")
	}
	h, document := providerRegisterOIDCRouter(t, c)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, request(providerRegisterOIDCBody))
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	var definition, output, doc map[string]any
	if json.Unmarshal(ops[0].Wire.Definition, &definition) != nil || json.Unmarshal(w.Body.Bytes(), &output) != nil || json.Unmarshal(document.JSON(), &doc) != nil {
		t.Fatal("invalid wire/output")
	}
	body := definition["requestBody"].(map[string]any)["content"].(map[string]any)["application/json"].(map[string]any)["schema"].(map[string]any)
	if body["additionalProperties"] != false || !slices.Equal(body["required"].([]any), []any{"issuer", "staticMetadata", "domains", "mapping"}) || len(body["properties"].(map[string]any)) != 4 {
		t.Fatal("open or different request")
	}
	properties := body["properties"].(map[string]any)
	metadata := properties["staticMetadata"].(map[string]any)
	mapping := properties["mapping"].(map[string]any)
	if metadata["additionalProperties"] != false || mapping["additionalProperties"] != false || len(metadata["properties"].(map[string]any)) != 4 || len(mapping["properties"].(map[string]any)) != 5 {
		t.Fatal("open nested input")
	}
	if properties["issuer"].(map[string]any)["maxLength"] != float64(2048) || metadata["properties"].(map[string]any)["authorizationEndpoint"].(map[string]any)["maxLength"] != float64(4096) {
		t.Fatal("wire/native scalar bound mismatch")
	}
	domains := properties["domains"].(map[string]any)
	if domains["minItems"] != float64(1) || domains["maxItems"] != float64(128) || domains["uniqueItems"] != true || domains["items"].(map[string]any)["maxLength"] != float64(253) {
		t.Fatal("domain bounds mismatch")
	}
	parameters := definition["parameters"].([]any)
	if len(parameters) != 1 || parameters[0].(map[string]any)["name"] != "Idempotency-Key" || parameters[0].(map[string]any)["required"] != true {
		t.Fatal("lost exact key")
	}
	result := definition["responses"].(map[string]any)["200"].(map[string]any)["content"].(map[string]any)["application/json"].(map[string]any)["schema"].(map[string]any)
	if result["additionalProperties"] != false || len(result["properties"].(map[string]any)) != 6 || len(output) != 6 {
		t.Fatal("open output")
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
		t.Fatal("additional route selected")
	}
	offOps, err := identityhttp.NewOperationDescriptors(identityhttp.FeatureServices{})
	if err != nil {
		t.Fatal(err)
	}
	off, offDoc, err := identityhttp.NewRouter(identityhttp.TransportPolicy{Network: c.Network, HandlerTimeout: time.Second, Document: identityhttp.DocumentConfig{Title: "Identity", Version: "1"}}, offOps, nil)
	if err != nil {
		t.Fatal(err)
	}
	w = httptest.NewRecorder()
	off.ServeHTTP(w, request(providerRegisterOIDCBody))
	if w.Code != 404 {
		t.Fatal("unselected registration route available")
	}
	if json.Unmarshal(offDoc.JSON(), &doc) != nil || len(doc["paths"].(map[string]any)) != 0 {
		t.Fatal("unselected operation advertised")
	}
}

func FuzzProviderRegisterOIDCDecode(f *testing.F) {
	f.Add(providerRegisterOIDCBody)
	f.Add(`{"mode":"discovery","domains":["example.test"],"mapping":{"version":1,"subjectClaim":"sub"}}`)
	f.Add(`{}`)
	f.Add(`{"issuer":null,"staticMetadata":null,"domains":null,"mapping":null}`)
	key, _ := identity.NewIdempotencyKey([]byte("registration-parser-seed"))
	f.Fuzz(func(t *testing.T, body string) {
		if len(body) > 65536 {
			t.Skip()
		}
		var fields map[string]json.RawMessage
		if json.Unmarshal([]byte(body), &fields) != nil {
			return
		}
		if _, discovery := fields["mode"]; discovery {
			request, err := providerRegisterOIDCDiscoveryDecode(fields, key)
			if err != nil {
				return
			}
			mapping, mappingErr := request.Mapping.Spec()
			if mappingErr != nil || mapping.Version == 0 || len(request.Domains) < 1 || len(request.Domains) > 128 || request.Key != key || len(fields) != 3 || fields["domains"] == nil || fields["mapping"] == nil {
				t.Fatal("successful discovery parse has invalid typed shape")
			}
			return
		}
		request, err := providerRegisterOIDCDecode(fields, key)
		if err != nil {
			return
		}
		metadata, metadataErr := request.StaticMetadata.Spec()
		mapping, mappingErr := request.Mapping.Spec()
		if metadataErr != nil || mappingErr != nil || metadata.Issuer != request.Issuer || mapping.Version == 0 || len(request.Domains) < 1 || len(request.Domains) > 128 || request.Key == (identity.IdempotencyKey{}) {
			t.Fatal("successful parse has invalid typed shape")
		}
	})
}
