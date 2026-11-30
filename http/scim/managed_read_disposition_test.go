package scimhttp_test

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	identityhttp "github.com/faustbrian/go-identity/http"
	scimhttp "github.com/faustbrian/go-identity/http/scim"
	jsonschema "github.com/faustbrian/go-json-schema/v2"
	scim "github.com/faustbrian/go-scim"
)

func TestManagedReadPreservesMappingDispositionOnGetAndList(t *testing.T) {
	for _, disposed := range []bool{false, true} {
		for _, path := range []string{managedGetPath, managedListPath} {
			name := "retained"
			if disposed {
				name = "disposed"
			}
			t.Run(name+path, func(t *testing.T) {
				f := newManagedFixture(t)
				if disposed {
					var err error
					f.owner.record, err = scim.NewConnectionRecordWithDisposedMappings(f.owner.record.Scope(), f.owner.record.DeprovisionPolicy(), f.owner.record.Version())
					if err != nil {
						t.Fatal(err)
					}
				}
				query := "?connectionID=" + managedConnection
				if path == managedListPath {
					query = "?organizationID=" + managedOrganization + "&limit=1"
				}
				w := managedServe(f.handler(t), f.request(path+query))
				if w.Code != http.StatusOK {
					t.Fatalf("native %s read returned status %d", name, w.Code)
				}
				body := w.Body.Bytes()
				if path == managedListPath {
					var page struct {
						Connections []json.RawMessage `json:"connections"`
					}
					if err := json.Unmarshal(body, &page); err != nil || len(page.Connections) != 1 {
						t.Fatalf("expected one native connection: %v", err)
					}
					body = page.Connections[0]
				}
				var view scimhttp.ManagedConnectionView
				if err := json.Unmarshal(body, &view); err != nil {
					t.Fatal(err)
				}
				if view.TenantID != managedTenant || view.OrganizationID != managedOrganization || view.ProviderID != "managed-provider" || view.ConnectionID != managedConnection || view.Version != 7 || view.DeprovisionPolicy != "remove-membership" {
					t.Fatal("mapping disposition changed native scope, version or policy")
				}
				var fields map[string]json.RawMessage
				if err := json.Unmarshal(body, &fields); err != nil {
					t.Fatal(err)
				}
				marker, present := fields["mappingsDisposed"]
				if disposed {
					if !present || string(marker) != "true" || string(fields["mappings"]) != "[]" {
						t.Fatal("disposed mappings must be an explicit empty array with a true disposition marker")
					}
					return
				}
				if present {
					t.Fatal("retained mappings must omit the disposition marker")
				}
				want := scimhttp.ManagedMappingView{Source: "userName", Target: "scim_user_name", Writable: true}
				if len(view.Mappings) != 1 || view.Mappings[0] != want {
					t.Fatal("ordinary read lost the native stored mapping")
				}
			})
		}
	}
}

func TestManagedReadWireSeparatesRetainedAndDisposedMappingShapes(t *testing.T) {
	f := newManagedFixture(t)
	feature, err := scimhttp.NewManagedReadFeature(f.config)
	if err != nil {
		t.Fatal(err)
	}
	ops, err := identityhttp.NewOperationDescriptors(identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
	if err != nil {
		t.Fatal(err)
	}
	_, document := protocolRouter(t, f.config.Network, ops)
	var wire struct {
		Paths map[string]struct {
			Get struct {
				Responses map[string]struct {
					Content map[string]struct {
						Schema json.RawMessage `json:"schema"`
					} `json:"content"`
				} `json:"responses"`
			} `json:"get"`
		} `json:"paths"`
	}
	if err := json.Unmarshal(document.JSON(), &wire); err != nil {
		t.Fatal(err)
	}
	const mapping = `{"source":"userName","target":"scim_user_name","writable":true}`
	const prefix = `{"tenantID":"` + managedTenant + `","organizationID":"` + managedOrganization + `","providerID":"managed-provider","connectionID":"` + managedConnection + `","deprovisionPolicy":"remove-membership","version":7,`
	for _, path := range []string{managedGetPath, managedListPath} {
		t.Run(path, func(t *testing.T) {
			definition := wire.Paths[path].Get.Responses["200"].Content["application/json"].Schema
			if len(definition) == 0 {
				t.Fatal("read OpenAPI omitted the success schema")
			}
			recordDefinition := definition
			if path == managedListPath {
				var page struct {
					Properties struct {
						Connections struct {
							Items json.RawMessage `json:"items"`
						} `json:"connections"`
					} `json:"properties"`
				}
				if err := json.Unmarshal(definition, &page); err != nil {
					t.Fatal(err)
				}
				recordDefinition = page.Properties.Connections.Items
			}
			var record struct {
				OneOf []json.RawMessage `json:"oneOf"`
			}
			if err := json.Unmarshal(recordDefinition, &record); err != nil || len(record.OneOf) != 2 {
				t.Fatal("read record schema must declare exactly two exclusive mapping shapes")
			}
			compiler, err := jsonschema.NewCompiler()
			if err != nil {
				t.Fatal(err)
			}
			schema, err := compiler.Compile(t.Context(), definition)
			if err != nil {
				t.Fatal(err)
			}
			for _, test := range []struct {
				name   string
				fields string
				valid  bool
			}{
				{"retained", `"mappings":[` + mapping + `]`, true},
				{"retained maximum", `"mappings":[` + strings.Repeat(mapping+",", 127) + mapping + `]`, true},
				{"retained over maximum", `"mappings":[` + strings.Repeat(mapping+",", 128) + mapping + `]`, false},
				{"disposed", `"mappings":[],"mappingsDisposed":true`, true},
				{"unmarked empty", `"mappings":[]`, false},
				{"false empty", `"mappings":[],"mappingsDisposed":false`, false},
				{"false retained", `"mappings":[` + mapping + `],"mappingsDisposed":false`, false},
				{"disposed with entries", `"mappings":[` + mapping + `],"mappingsDisposed":true`, false},
				{"disposed null mappings", `"mappings":null,"mappingsDisposed":true`, false},
				{"disposed missing mappings", `"mappingsDisposed":true`, false},
				{"retained unknown field", `"mappings":[` + mapping + `],"unknown":true`, false},
				{"disposed unknown field", `"mappings":[],"mappingsDisposed":true,"unknown":true`, false},
			} {
				t.Run(test.name, func(t *testing.T) {
					body := prefix + test.fields + "}"
					if path == managedListPath {
						body = `{"connections":[` + body + `]}`
					}
					result, err := schema.Validate(t.Context(), []byte(body))
					if err != nil || result.Valid != test.valid {
						t.Fatalf("read schema validity = %v, want %v: %v", result.Valid, test.valid, err)
					}
				})
			}
		})
	}
}

func TestManagedCreateStillRefusesDisposedMappingResults(t *testing.T) {
	f := newManagedCreateFixture(t)
	var err error
	f.owner.result.Connection, err = scim.NewConnectionRecordWithDisposedMappings(f.owner.result.Connection.Scope(), scim.RemoveMembership, 1)
	if err != nil {
		t.Fatal(err)
	}
	h, _ := f.router(t)
	w := managedServe(h, f.request(managedCreateBody))
	if w.Code != http.StatusServiceUnavailable || strings.Contains(w.Body.String(), managedIssuedBearer) || strings.Contains(w.Body.String(), `"connection"`) {
		t.Fatal("write result conversion must not accept a disposed mapping record or disclose its bearer")
	}
}
