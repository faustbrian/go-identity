package ssohttp

import (
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	identityhttp "github.com/faustbrian/go-identity/http"
)

func TestProviderUpdateOAuth2EndpointWireBoundary(t *testing.T) {
	for _, field := range []string{"authorizationEndpoint", "tokenEndpoint", "identityEndpoint", "revocationEndpoint"} {
		for _, size := range []int{2048, 2049} {
			t.Run(fmt.Sprintf("HTTP/%s/%d", field, size), func(t *testing.T) {
				c, owner, _, request := providerUpdateFixture(t)
				owner.result.Provider.Protocol = "oauth2"
				configuration := map[string]string{
					"protocol":              "oauth2",
					"authorizationEndpoint": "https://idp.example/authorize",
					"tokenEndpoint":         "https://idp.example/token",
					"identityEndpoint":      "https://idp.example/identity",
					"revocationEndpoint":    "https://idp.example/revoke",
				}
				const prefix = "https://idp.example/"
				configuration[field] = prefix + strings.Repeat("a", size-len(prefix))
				body, err := json.Marshal(map[string]any{
					"providerID": "configured-provider", "expectedVersion": 3,
					"configuration": configuration,
					"mapping":       map[string]any{"version": 2, "subjectClaim": "sub"},
				})
				if err != nil {
					t.Fatal(err)
				}
				h, _ := providerUpdateRouter(t, c)
				w := httptest.NewRecorder()
				h.ServeHTTP(w, request(string(body)))
				wantStatus, wantCalls := 200, 1
				if size == 2049 {
					wantStatus, wantCalls = 400, 0
				}
				if w.Code != wantStatus || owner.calls != wantCalls {
					t.Fatalf("%d-byte endpoint: status=%d native=%d; want status=%d native=%d: %s", size, w.Code, owner.calls, wantStatus, wantCalls, w.Body.String())
				}
			})
		}
	}
	var definition map[string]any
	if json.Unmarshal(providerUpdateWire("__Host-identity_session", false).Definition, &definition) != nil {
		t.Fatal("invalid wire")
	}
	body := definition["requestBody"].(map[string]any)["content"].(map[string]any)["application/json"].(map[string]any)["schema"].(map[string]any)
	profiles := body["properties"].(map[string]any)["configuration"].(map[string]any)["oneOf"].([]any)
	for _, raw := range profiles {
		properties := raw.(map[string]any)["properties"].(map[string]any)
		protocol := properties["protocol"].(map[string]any)["const"].(string)
		fields, maximum := []string{"authorizationEndpoint", "tokenEndpoint", "jwksURI"}, float64(4096)
		if protocol == "oauth2" {
			fields, maximum = []string{"authorizationEndpoint", "tokenEndpoint", "identityEndpoint", "revocationEndpoint"}, 2048
		}
		for _, field := range fields {
			t.Run("schema/"+protocol+"/"+field, func(t *testing.T) {
				if got := properties[field].(map[string]any)["maxLength"]; got != maximum {
					t.Fatalf("maxLength=%v, want %v to match native endpoint boundary", got, maximum)
				}
			})
		}
	}
}

func TestProviderUpdateWireMatchesHTTPAndCanonicalContract(t *testing.T) {
	c, _, _, request := providerUpdateFixture(t)
	feature, err := NewProviderUpdateFeature(c)
	if err != nil {
		t.Fatal(err)
	}
	operations := feature.Operations()
	if len(operations) != 1 {
		t.Fatal("update selected another lifecycle operation")
	}
	op := operations[0]
	if op.Record.Idempotency != "keyed" || op.Record.RatePolicy != "rate.admin" || op.Route.Path != providerUpdatePath {
		t.Fatal("changed canonical keyed admin operation")
	}
	h, _ := providerUpdateRouter(t, c)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, request(providerUpdateOIDCBody))
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	var definition, output map[string]any
	if json.Unmarshal(op.Wire.Definition, &definition) != nil || json.Unmarshal(w.Body.Bytes(), &output) != nil {
		t.Fatal("invalid wire or output")
	}
	body := definition["requestBody"].(map[string]any)["content"].(map[string]any)["application/json"].(map[string]any)["schema"].(map[string]any)
	if body["additionalProperties"] != false || !slices.Equal(body["required"].([]any), []any{"providerID", "expectedVersion", "configuration", "mapping"}) {
		t.Fatal("request lost exact closed required fields")
	}
	properties := body["properties"].(map[string]any)
	if len(properties) != 4 {
		t.Fatal("request advertises authority/command override")
	}
	profiles := properties["configuration"].(map[string]any)["oneOf"].([]any)
	if len(profiles) != 2 {
		t.Fatal("wire does not distinguish exact static profiles")
	}
	for i, protocol := range []string{"oidc", "oauth2"} {
		profile := profiles[i].(map[string]any)
		if profile["additionalProperties"] != false || profile["properties"].(map[string]any)["protocol"].(map[string]any)["const"] != protocol {
			t.Fatal("configuration profile is open or mistagged")
		}
	}
	parameters := definition["parameters"].([]any)
	if len(parameters) != 1 || parameters[0].(map[string]any)["name"] != "Idempotency-Key" || parameters[0].(map[string]any)["required"] != true {
		t.Fatal("wire lost single mandatory request key")
	}
	success := definition["responses"].(map[string]any)["200"].(map[string]any)["content"].(map[string]any)["application/json"].(map[string]any)["schema"].(map[string]any)
	if success["additionalProperties"] != false || len(output) != len(success["properties"].(map[string]any)) {
		t.Fatal("response does not match closed projection")
	}
	for _, name := range success["required"].([]any) {
		if output[name.(string)] == nil {
			t.Fatal("missing documented output", name)
		}
	}
	for name := range output {
		if success["properties"].(map[string]any)[name] == nil {
			t.Fatal("undocumented output", name)
		}
	}
	completion := output["completion"].(map[string]any)
	if len(completion) != 2 || completion["outcome"] != "committed" {
		t.Fatal("lost original bounded native completion")
	}

	ops, err := identityhttp.NewOperationDescriptors(identityhttp.FeatureServices{})
	if err != nil {
		t.Fatal(err)
	}
	off, doc, err := identityhttp.NewRouter(identityhttp.TransportPolicy{Network: c.Network, HandlerTimeout: time.Second, Document: identityhttp.DocumentConfig{Title: "Identity", Version: "1"}}, ops, nil)
	if err != nil {
		t.Fatal(err)
	}
	w = httptest.NewRecorder()
	off.ServeHTTP(w, request(providerUpdateOIDCBody))
	var unselected map[string]any
	if w.Code != 404 || json.Unmarshal(doc.JSON(), &unselected) != nil {
		t.Fatal("update was not opt-in")
	}
	if _, exists := unselected["paths"].(map[string]any)[providerUpdatePath]; exists {
		t.Fatal("unselected update advertised")
	}
}
