package scimhttp_test

import (
	"encoding/json"
	"net/http"
	"testing"

	identityhttp "github.com/faustbrian/go-identity/http"
	scimhttp "github.com/faustbrian/go-identity/http/scim"
	jsonschema "github.com/faustbrian/go-json-schema/v2"
)

func TestManagedTokenRevokeCookieWireMatchesCanonicalTransport(t *testing.T) {
	f := newManagedTokenRevokeCookieFixture(t)
	feature, err := scimhttp.NewManagedTokenRevokeCookieFeature(f.config)
	if err != nil {
		t.Fatal(err)
	}
	operations, err := identityhttp.NewOperationDescriptors(identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
	if err != nil {
		t.Fatal(err)
	}
	handler, document := protocolRouter(t, f.config.Network, operations)
	var wire struct {
		Paths map[string]map[string]struct {
			OperationID string `json:"operationId"`
			Parameters  []struct {
				Name     string `json:"name"`
				In       string `json:"in"`
				Required bool   `json:"required"`
			} `json:"parameters"`
			Security    []map[string][]string `json:"security"`
			RequestBody struct {
				Content map[string]struct {
					Schema json.RawMessage `json:"schema"`
				} `json:"content"`
			} `json:"requestBody"`
			Responses map[string]struct {
				Content map[string]struct {
					Schema json.RawMessage `json:"schema"`
				} `json:"content"`
			} `json:"responses"`
		} `json:"paths"`
		Components struct {
			SecuritySchemes map[string]struct {
				Type string `json:"type"`
				In   string `json:"in"`
				Name string `json:"name"`
			} `json:"securitySchemes"`
		} `json:"components"`
	}
	if err := json.Unmarshal(document.JSON(), &wire); err != nil {
		t.Fatal(err)
	}
	op := wire.Paths[managedTokenRevokePath]["post"]
	if len(wire.Paths) != 1 || len(wire.Paths[managedTokenRevokePath]) != 1 || op.OperationID != "identity.scim.connection-token-revoke" || len(op.Security) != 1 || len(op.Security[0]) != 1 {
		t.Fatal("cookie selection did not retain the single canonical token-revoke operation")
	}
	for name := range op.Security[0] {
		scheme := wire.Components.SecuritySchemes[name]
		if scheme.Type != "apiKey" || scheme.In != "cookie" || scheme.Name != "__Host-revoke_session" {
			t.Fatal("cookie selection advertised another authentication profile")
		}
	}
	headers := map[string]bool{"Origin": false, "X-CSRF-Token": false}
	for _, parameter := range op.Parameters {
		if _, ok := headers[parameter.Name]; !ok || parameter.In != "header" || !parameter.Required {
			t.Fatal("wire contract advertised caller keys or another authority channel")
		}
		headers[parameter.Name] = true
	}
	if len(op.Parameters) != 2 || !headers["Origin"] || !headers["X-CSRF-Token"] {
		t.Fatal("wire contract omitted required browser custody")
	}
	compiler, err := jsonschema.NewCompiler()
	if err != nil {
		t.Fatal(err)
	}
	validate := func(definition json.RawMessage, body string, want bool) {
		t.Helper()
		schema, err := compiler.Compile(t.Context(), definition)
		if err != nil {
			t.Fatal(err)
		}
		result, err := schema.Validate(t.Context(), []byte(body))
		if err != nil || result.Valid != want {
			t.Fatalf("cookie token-revoke schema accepted=%t want=%t: %v", result.Valid, want, err)
		}
	}
	validate(op.RequestBody.Content["application/json"].Schema, managedTokenRevokeBody, true)
	validate(op.RequestBody.Content["application/json"].Schema, `{"connectionID":"`+managedConnection+`","expectedVersion":7}`, false)
	w := managedServe(handler, f.request(managedTokenRevokeBody))
	if w.Code != http.StatusOK {
		t.Fatalf("selected route did not produce its documented success: status %d", w.Code)
	}
	validate(op.Responses["200"].Content["application/json"].Schema, w.Body.String(), true)
	validate(op.Responses["200"].Content["application/json"].Schema, `{"propagation":"pending"}`, false)
}
